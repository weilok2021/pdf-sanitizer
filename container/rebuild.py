"""Stage 2, inside the sandbox: build a new PDF from page pixels.

Input:  the pixel stream described in protocol.py, on stdin. The host has
        already checked it, and this stage checks it again.
Output: the finished PDF on stdout.
Usage:  python -I rebuild.py <dpi> <ocr|no-ocr> <language>

This stage never sees the original document. Each page of the new PDF is one
picture, plus invisible OCR text when OCR is on, so you can still search
and select the text. OCR is slow, so it runs on several pages at once in
worker processes, and the pages are put back in order.
"""

import concurrent.futures
import multiprocessing
import os
import re
import sys
import zlib
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import protocol  # noqa: E402
import pymupdf  # noqa: E402

MAX_WORKERS = 8
# Page pixels handed to the workers at one time, in bytes. OCR needs several
# times a page's own size, so this keeps large pages inside the memory limit.
# A single page may be larger: it then runs alone.
MAX_IN_FLIGHT = 192 * 1024 * 1024

# Photo pages are stored as JPEG, which is many times smaller. Text pages stay
# lossless: JPEG makes them bigger, and blurs the letters.
JPEG_QUALITY = 90
JPEG_MIN_GAIN = 3


def fail(message):
    print(f"rebuild: {message}", file=sys.stderr)
    sys.exit(2)


def worker_count():
    """Leave two cores for the rest of the computer, and use at most 8."""
    return max(1, min(MAX_WORKERS, (os.cpu_count() or 1) - 2))


def gray_samples(samples):
    """Return one value per pixel if the page is grey, else None.

    A grey page stores one value per pixel instead of three, which makes
    a text page about half the size in the finished PDF.
    """
    red = samples[0::3]
    if red == samples[1::3] and red == samples[2::3]:
        return red
    return None


def page_pixmap(width, height, samples, gray):
    if gray is not None:
        return pymupdf.Pixmap(pymupdf.csGRAY, width, height, gray, 0)
    return pymupdf.Pixmap(pymupdf.csRGB, width, height, samples, 0)


def photo_jpeg(pix):
    """Return the page as JPEG if that is much smaller than lossless, else None."""
    jpeg = pix.tobytes("jpg", jpg_quality=JPEG_QUALITY)
    if len(jpeg) * JPEG_MIN_GAIN < len(zlib.compress(pix.samples_mv, 1)):
        return jpeg
    return None


def use_smaller_image(doc, width, height, gray, jpeg):
    """Swap the page picture in a one-page OCR PDF for its grey or JPEG version.

    OCR must run on the colour picture (MuPDF finds no text in a grey one),
    so this overwrites the picture's data afterwards, in place. If the PDF
    does not hold exactly the picture expected, it stays as it is.
    """
    images = doc[0].get_images()
    if len(images) != 1:
        return
    xref, _, img_width, img_height, bits, colorspace = images[0][:6]
    if (img_width, img_height, bits, colorspace) != (width, height, 8, "DeviceRGB"):
        return
    if jpeg is not None:
        doc.update_stream(xref, jpeg, compress=False)
        doc.xref_set_key(xref, "Filter", "/DCTDecode")
    else:
        doc.update_stream(xref, gray, compress=True)
    doc.xref_set_key(xref, "ColorSpace", "/DeviceRGB" if gray is None else "/DeviceGray")
    doc.xref_set_key(xref, "DecodeParms", "null")


def ocr_page(width, height, samples, dpi, language):
    """Runs in a worker process. Return a one-page PDF with OCR text."""
    gray = gray_samples(samples)
    jpeg = photo_jpeg(page_pixmap(width, height, samples, gray))
    pix = pymupdf.Pixmap(pymupdf.csRGB, width, height, samples, 0)
    pix.set_dpi(dpi, dpi)
    with pymupdf.open("pdf", pix.pdfocr_tobytes(compress=True, language=language)) as doc:
        if gray is not None or jpeg is not None:
            use_smaller_image(doc, width, height, gray, jpeg)
        return doc.tobytes()


def add_image_page(out, width, height, samples, dpi):
    """Add one page that holds only the picture (no OCR)."""
    pix = page_pixmap(width, height, samples, gray_samples(samples))
    jpeg = photo_jpeg(pix)
    page = out.new_page(width=width * 72 / dpi, height=height * 72 / dpi)
    if jpeg is not None:
        page.insert_image(page.rect, stream=jpeg)
    else:
        page.insert_image(page.rect, pixmap=pix)


def append_pdf(out, one_page):
    with pymupdf.open("pdf", one_page) as src:
        out.insert_pdf(src)


def build_with_ocr(inp, out, pages, dpi, language):
    workers = worker_count()
    context = multiprocessing.get_context("forkserver")
    with concurrent.futures.ProcessPoolExecutor(max_workers=workers, mp_context=context) as pool:
        pending = deque()  # (page size in bytes, the worker's result), in page order
        in_flight = 0

        def finish_oldest():
            nonlocal in_flight
            size, result = pending.popleft()
            append_pdf(out, result.result())
            in_flight -= size

        for _ in range(pages):
            width, height = protocol.read_page_size(inp)
            size = protocol.page_bytes(width, height)
            # Make room before reading the page, so only a few are in memory at once.
            while pending and (len(pending) >= workers + 2 or in_flight + size > MAX_IN_FLIGHT):
                finish_oldest()
            samples = protocol.read_exact(inp, size)
            pending.append((size, pool.submit(ocr_page, width, height, samples, dpi, language)))
            in_flight += size
            del samples  # the worker has its own copy
        protocol.expect_end(inp)
        while pending:
            finish_oldest()


def build_without_ocr(inp, out, pages, dpi):
    for _ in range(pages):
        width, height = protocol.read_page_size(inp)
        samples = protocol.read_exact(inp, protocol.page_bytes(width, height))
        add_image_page(out, width, height, samples, dpi)
    protocol.expect_end(inp)


def main():
    if len(sys.argv) != 4 or sys.argv[2] not in ("ocr", "no-ocr"):
        fail("usage: rebuild.py <dpi> <ocr|no-ocr> <language>")
    dpi = int(sys.argv[1])
    ocr = sys.argv[2] == "ocr"
    language = sys.argv[3]
    if not re.fullmatch(r"[a-z_]{3,20}(\+[a-z_]{3,20}){0,4}", language):
        fail("bad OCR language name")

    stdout = protocol.take_stdout()
    inp = sys.stdin.buffer
    out = pymupdf.open()
    try:
        pages = protocol.read_header(inp)
        if ocr:
            build_with_ocr(inp, out, pages, dpi, language)
        else:
            build_without_ocr(inp, out, pages, dpi)
    except protocol.StreamError as e:
        fail(f"bad pixel stream: {e}")

    stdout.write(out.tobytes(garbage=3, deflate=True))
    stdout.flush()


if __name__ == "__main__":
    main()
