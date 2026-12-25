"""Stage 2, inside the sandbox: build a new PDF from page pixels.

Input:  the pixel stream described in protocol.py, on stdin. The host has
        already checked it, and this stage checks it again.
Output: the finished PDF on stdout.
Usage:  python -I rebuild.py <dpi> <ocr|no-ocr> <language>

This stage never sees the original document. Each page of the new PDF is one
picture, plus invisible OCR text when OCR is on, so you can still search
and select the text. OCR is slow, so it runs on several pages at once, each in
its own process, and the pages are put back in order. A page that is too much
for OCR is kept as a picture without text, and named on stderr at the end.
"""

import multiprocessing
import os
import re
import signal
import sys
import time
import zlib
from collections import deque
from dataclasses import dataclass
from multiprocessing import forkserver

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import protocol  # noqa: E402
import pymupdf  # noqa: E402

MAX_WORKERS = 8
# How long OCR may take on one page. A text page takes a few seconds. The grain
# of a bad photo can look like thousands of letters, and take many minutes.
OCR_SECONDS = 60
# Page pixels handed to the workers at one time, in bytes. OCR needs several
# times a page's own size, so this keeps large pages inside the memory limit.
# A single page may be larger: it then runs alone.
MAX_IN_FLIGHT = 192 * 1024 * 1024
# Who Linux stops when the container runs out of memory: the highest score plus
# size, where 1000 counts as much as the whole memory limit. First a worker, then
# the server that starts them, and last this process (0), which holds the copy.
WORKER_STOP_SCORE = 1000
SERVER_STOP_SCORE = 900
# What multiprocessing reports for a worker whose server died before it.
UNKNOWN_EXIT = 255

# Photo pages are stored as JPEG, which is many times smaller. Text pages stay
# lossless: JPEG makes them bigger, and blurs the letters.
JPEG_QUALITY = 90
JPEG_MIN_GAIN = 3
CHUNK = 1024 * 1024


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
    # Only the lossless size matters, so count it and keep none of the data.
    packer, size = zlib.compressobj(1), 0
    pixels = pix.samples_mv
    for start in range(0, len(pixels), CHUNK):
        size += len(packer.compress(pixels[start : start + CHUNK]))
        if size > len(jpeg) * JPEG_MIN_GAIN:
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
    """Return a one-page PDF with OCR text."""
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
        xref = page.insert_image(page.rect, pixmap=pix)
        # Pack it now. Otherwise every page stays in memory at its full size until the end.
        out.update_stream(xref, pix.samples, compress=True)


def append_pdf(out, one_page):
    with pymupdf.open("pdf", one_page) as src:
        out.insert_pdf(src)


def ocr_worker(pipe, width, height, dpi, language):
    """The whole life of a worker process: OCR one page, send it and end.

    With one process per page, all its memory is given back, and a page that
    is too much for OCR takes nothing else down with it.
    """
    set_stop_score(WORKER_STOP_SCORE)
    pipe.send_bytes(ocr_page(width, height, pipe.recv_bytes(), dpi, language))


def start_worker_server():
    """Return the context that starts workers.

    A process takes over the stop score of the one that starts it. So raise it
    here while the server starts, and then take it back. That way a new worker
    goes before this process even before it has set its own score.

    If the server dies, multiprocessing starts another one by itself.
    """
    context = multiprocessing.get_context("forkserver")
    context.set_forkserver_preload(["pymupdf"])  # load it once, not once per page
    set_stop_score(SERVER_STOP_SCORE)
    forkserver.ensure_running()
    set_stop_score(0)
    return context


def set_stop_score(score):
    try:
        with open("/proc/self/oom_score_adj", "w") as f:
            f.write(str(score))
    except OSError:
        pass


@dataclass
class Job:
    """One page that a worker is busy with."""

    number: int
    width: int
    height: int
    samples: bytes  # kept, in case the page must go on without OCR
    process: multiprocessing.Process | None  # None if it could not be started
    pipe: object  # pixels go in, the finished page comes out
    deadline: float


def start_job(context, number, width, height, samples, dpi, language):
    pipe, worker_end = context.Pipe()
    process = context.Process(target=ocr_worker, args=(worker_end, width, height, dpi, language), daemon=True)
    try:
        process.start()
    except (EOFError, OSError):
        process = None  # the server died just now; the next page gets a new one
    worker_end.close()  # so that a worker that dies ends the pipe
    if process:
        try:
            pipe.send_bytes(samples)
        except OSError:
            pass  # the worker died; finish_job sees that too
    return Job(number, width, height, samples, process, pipe, time.monotonic() + OCR_SECONDS)


def kill_worker(process):
    """Like process.kill(), which does nothing once the worker's server is gone."""
    try:
        os.kill(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


def finish_job(job):
    """Wait for the page. Return it as a one-page PDF, or None if it was too much for OCR."""
    if job.process is None:
        job.pipe.close()
        return None
    page = None
    in_time = job.pipe.poll(max(0, job.deadline - time.monotonic()))
    if in_time:
        try:
            page = job.pipe.recv_bytes()
        except (EOFError, OSError):
            pass  # the worker died
    else:
        kill_worker(job.process)
    job.process.join()
    job.pipe.close()
    if page is None and in_time and 0 <= job.process.exitcode < UNKNOWN_EXIT:
        # It was not killed: OCR itself is broken, which would fail on every page.
        fail(f"OCR failed on page {job.number}")
    return page


def build_with_ocr(inp, out, pages, dpi, language):
    """Add every page to out. Return the numbers of the pages that have no OCR text."""
    workers = worker_count()
    context = start_worker_server()
    pending = deque()  # jobs, in page order
    in_flight = 0
    without_text = []

    def finish_oldest():
        nonlocal in_flight
        job = pending.popleft()
        page = finish_job(job)
        if page is None:
            without_text.append(job.number)
            add_image_page(out, job.width, job.height, job.samples, dpi)
        else:
            append_pdf(out, page)
        in_flight -= len(job.samples)

    def busy():
        return sum(not job.pipe.poll() for job in pending)

    for number in range(1, pages + 1):
        width, height = protocol.read_page_size(inp)
        size = protocol.page_bytes(width, height)
        # Make room before reading the page, so only a few are in memory at once.
        # Two finished pages may wait for a slower one before them.
        while pending and (
            busy() >= workers or len(pending) >= workers + 2 or in_flight + size > MAX_IN_FLIGHT
        ):
            finish_oldest()
        samples = protocol.read_exact(inp, size)
        pending.append(start_job(context, number, width, height, samples, dpi, language))
        in_flight += size
        del samples  # the job holds them, and lets go when the page is done
    protocol.expect_end(inp)
    while pending:
        finish_oldest()
    return without_text


def page_list(numbers):
    shown = ", ".join(map(str, numbers[:10]))
    return shown if len(numbers) <= 10 else f"{shown} and {len(numbers) - 10} more"


def build_without_ocr(inp, out, pages, dpi):
    for _ in range(pages):
        width, height = protocol.read_page_size(inp)
        samples = protocol.read_exact(inp, protocol.page_bytes(width, height))
        add_image_page(out, width, height, samples, dpi)
    protocol.expect_end(inp)


class PipeFile:
    """stdout, as the kind of file that PyMuPDF saves to.

    out.tobytes() would build the finished PDF next to the pages it is made
    of, and so needs twice the memory.
    """

    def __init__(self, pipe):
        self.pipe = pipe
        self.written = 0

    def write(self, data):
        self.pipe.write(data)
        self.written += len(data)
        return len(data)

    def tell(self):
        return self.written

    def seek(self, *_):
        raise OSError("a pipe cannot seek")


def write_pdf(out, pipe):
    out.save(PipeFile(pipe), garbage=3, deflate=True)
    pipe.flush()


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
        without_text = []
        if ocr:
            without_text = build_with_ocr(inp, out, pages, dpi, language)
        else:
            build_without_ocr(inp, out, pages, dpi)
    except protocol.StreamError as e:
        fail(f"bad pixel stream: {e}")

    write_pdf(out, stdout)
    if without_text:
        # The host looks for this line. It comes last, after Tesseract's own messages.
        print(f"{protocol.NO_TEXT_NOTE}{page_list(without_text)}", file=sys.stderr)


if __name__ == "__main__":
    main()
