"""Integration tests. They need Docker and a built sandbox (`pdf-sanitizer setup`).

They prove three things:
  1. The sandbox walls hold: no network, no root, no host files, limits set.
  2. Risky books come out with every dangerous feature gone and the text kept.
  3. A compromised or stuck renderer is caught and stopped.
"""

import io
import json
import os
import secrets
import signal
import subprocess
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from unittest import mock

from pdf_sanitizer import sandbox
from tests import fixtures

TAG = sandbox.image_tag()
READY = sandbox.docker_available() and sandbox.image_exists(TAG)
SKIP_REASON = "needs Docker and a built sandbox: run ./pdf-sanitizer setup"


def run_in_sandbox(code, stdin=b""):
    name = f"pdf-sanitizer-test-{secrets.token_hex(4)}"
    command = sandbox.sandbox_command(name, TAG, ["python", "-I", "-c", code])
    return subprocess.run(command, input=stdin, capture_output=True, timeout=180)


def probe(code):
    result = run_in_sandbox(code)
    if result.returncode != 0:
        raise AssertionError(result.stderr.decode(errors="replace"))
    return json.loads(result.stdout)


# Runs inside the sandbox image to inspect a finished PDF.
INSPECT_PDF = r"""
import json, re, sys, pymupdf
doc = pymupdf.open("pdf", sys.stdin.buffer.read())
risky = re.compile(r"/(JavaScript|JS|OpenAction|AA|Launch|EmbeddedFiles?|URI|Annots|AcroForm"
                   r"|Names|RichMedia|XFA|SubmitForm|ImportData|GoToR|GoToE)\b")
found = set()
for xref in range(1, doc.xref_length()):
    found.update(risky.findall(doc.xref_object(xref, compressed=True)))
found.update(risky.findall(doc.pdf_trailer(compressed=True)))
print(json.dumps({
    "pages": doc.page_count,
    "text": " ".join(page.get_text() for page in doc),
    "risky": sorted(found),
    "attachments": doc.embfile_count(),
    "links": sum(len(page.get_links()) for page in doc),
}))
"""


def inspect_pdf(data):
    result = run_in_sandbox(INSPECT_PDF, stdin=data)
    if result.returncode != 0:
        raise AssertionError(result.stderr.decode(errors="replace"))
    return json.loads(result.stdout)


# Runs inside the sandbox image. Makes a PDF of phone photos of a document:
# unevenly lit paper with camera noise. Each page is 3024 x 4032 pixels and as
# many points, which is how some apps save photos.
PHOTO_PDF = r"""
import os, sys, pymupdf
width, height = 756, 1008
small = pymupdf.Pixmap(pymupdf.csRGB, width, height, bytes(
    value + noise % 12
    for (y, noise_row) in ((y, os.urandom(width)) for y in range(height))
    for (x, noise) in enumerate(noise_row)
    for value in (240 - x * 50 // width, 235 - y * 50 // height, 225 - (x + y) * 50 // (width + height))
), 0)
jpeg = pymupdf.Pixmap(small, 3024, 4032, None).tobytes("jpg", jpg_quality=85)
doc = pymupdf.open()
for number in range(int(sys.argv[1])):
    page = doc.new_page(width=3024, height=4032)
    page.insert_image(page.rect, stream=jpeg)
    page.insert_text((300, 600), f"PHOTO {number + 1}", fontsize=300)
sys.stdout.buffer.write(doc.tobytes())
"""


def container_exists(name):
    result = subprocess.run(
        ["docker", "ps", "-a", "-q", "--filter", f"name=^{name}$"], capture_output=True, text=True
    )
    return bool(result.stdout.strip())


@unittest.skipUnless(READY, SKIP_REASON)
class SandboxWallsTest(unittest.TestCase):
    def test_no_network(self):
        info = probe(
            "import json, socket\n"
            "try:\n"
            "    socket.create_connection(('1.1.1.1', 53), timeout=5); reached = True\n"
            "except OSError:\n"
            "    reached = False\n"
            "print(json.dumps({'reached': reached, 'nics': sorted(n for _, n in socket.if_nameindex())}))"
        )
        self.assertFalse(info["reached"])
        self.assertEqual(info["nics"], ["lo"])

    def test_not_root_and_no_powers(self):
        info = probe(
            "import json, os\n"
            "status = dict(l.split(':\\t', 1) for l in open('/proc/self/status').read().splitlines() if ':\\t' in l)\n"
            "print(json.dumps({'uid': os.getuid(), 'gid': os.getgid(),"
            " 'cap_eff': status['CapEff'], 'cap_bnd': status['CapBnd'], 'no_new_privs': status['NoNewPrivs']}))"
        )
        self.assertEqual((info["uid"], info["gid"]), (65534, 65534))
        self.assertEqual(int(info["cap_eff"], 16), 0)
        self.assertEqual(int(info["cap_bnd"], 16), 0)
        self.assertEqual(info["no_new_privs"], "1")

    def test_file_system_is_read_only_and_tmp_cannot_run_programs(self):
        info = probe(
            "import json, os, subprocess\n"
            "def can_write(path):\n"
            "    try:\n"
            "        open(path, 'w').write('x'); return True\n"
            "    except OSError:\n"
            "        return False\n"
            "open('/tmp/run.sh', 'w').write('#!/bin/sh\\necho ran\\n'); os.chmod('/tmp/run.sh', 0o755)\n"
            "try:\n"
            "    subprocess.run(['/tmp/run.sh']); ran = True\n"
            "except PermissionError:\n"
            "    ran = False\n"
            "print(json.dumps({'app': can_write('/app/x'), 'etc': can_write('/etc/x'),"
            " 'tmp': can_write('/tmp/x'), 'ran_from_tmp': ran}))"
        )
        self.assertEqual(info, {"app": False, "etc": False, "tmp": True, "ran_from_tmp": False})

    def test_host_files_are_not_visible(self):
        info = probe(
            "import json, os\n"
            "mounts = [l.split()[1] for l in open('/proc/mounts')]\n"
            "print(json.dumps({'mnt_c': os.path.exists('/mnt/c'), 'home': os.listdir('/home'),"
            " 'host_mounts': [m for m in mounts if m.startswith(('/mnt', '/home', '/root', '/host', '/run/desktop'))]}))"
        )
        self.assertEqual(info, {"mnt_c": False, "home": [], "host_mounts": []})

    def test_memory_and_process_limits(self):
        info = probe(
            "import json\n"
            "print(json.dumps({'mem': open('/sys/fs/cgroup/memory.max').read().strip(),"
            " 'pids': open('/sys/fs/cgroup/pids.max').read().strip()}))"
        )
        self.assertEqual(info, {"mem": str(2 * 1024**3), "pids": sandbox.PIDS})


@unittest.skipUnless(READY, SKIP_REASON)
class SanitizeTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def write(self, name, data):
        path = os.path.join(self.dir.name, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def sanitize(self, path, kind, **options):
        out = io.BytesIO()
        outcome = sandbox.sanitize(path, out, kind, timeout=120, **options)
        return outcome.pages, out.getvalue()

    def test_inspector_sees_the_dangers_in_the_original(self):
        # Control: proves the inspector would catch what the next tests look for.
        report = inspect_pdf(fixtures.risky_pdf())
        for key in ("JavaScript", "JS", "OpenAction", "AA", "Launch", "EmbeddedFiles", "URI", "Annots", "AcroForm"):
            self.assertIn(key, report["risky"])
        self.assertEqual(report["attachments"], 1)

    def test_risky_pdf_comes_out_clean_with_text(self):
        path = self.write("risky.pdf", fixtures.risky_pdf())
        pages, data = self.sanitize(path, "pdf")
        report = inspect_pdf(data)
        self.assertEqual(pages, 1)
        self.assertEqual(report["pages"], 1)
        self.assertEqual(report["risky"], [])
        self.assertEqual(report["attachments"], 0)
        self.assertEqual(report["links"], 0)
        self.assertIn(fixtures.PDF_MARKER, report["text"])

    def test_risky_epub_comes_out_clean_with_text(self):
        path = os.path.join(self.dir.name, "risky.epub")
        fixtures.write_epub(path)
        pages, data = self.sanitize(path, "epub")
        report = inspect_pdf(data)
        self.assertGreaterEqual(pages, 1)
        self.assertEqual(report["risky"], [])
        self.assertEqual(report["links"], 0)
        self.assertIn(fixtures.EPUB_MARKER, report["text"])

    def test_without_ocr_there_is_no_text(self):
        path = self.write("risky.pdf", fixtures.risky_pdf())
        _, data = self.sanitize(path, "pdf", ocr=False)
        report = inspect_pdf(data)
        self.assertEqual(report["risky"], [])
        self.assertEqual(report["text"].strip(), "")

    def test_damaged_pdf_still_gets_a_copy_and_the_damage_is_reported(self):
        # MuPDF's warnings once landed between the pixels, and the user was
        # told that the file may be malicious.
        path = self.write("damaged.pdf", fixtures.damaged_pdf())
        out = io.BytesIO()
        outcome = sandbox.sanitize(path, out, "pdf", timeout=120)
        text = inspect_pdf(out.getvalue())["text"]
        self.assertIn("PAGE ONE", text)
        self.assertIn("PAGE THREE", text)
        self.assertEqual((outcome.pages, outcome.blank_pages), (3, [2]))
        self.assertTrue(any("MuPDF" in note for note in outcome.reader_notes), outcome.reader_notes)

    def test_epub_with_a_css_mistake_still_gets_a_copy(self):
        files = fixtures.risky_epub()
        chapter = files["OEBPS/chapter1.xhtml"]
        files["OEBPS/chapter1.xhtml"] = chapter.replace("<p>", '<p style="colr: ;; foo(">')
        path = os.path.join(self.dir.name, "css.epub")
        fixtures.write_epub(path, files)
        _, data = self.sanitize(path, "epub")
        self.assertIn(fixtures.EPUB_MARKER, inspect_pdf(data)["text"])

    def test_healthy_pdf_has_no_notes(self):
        path = self.write("risky.pdf", fixtures.risky_pdf())
        outcome = sandbox.sanitize(path, io.BytesIO(), "pdf", ocr=False, timeout=120)
        self.assertEqual((outcome.blank_pages, outcome.reader_notes), ([], []))

    def photo_pdf(self, pages):
        name = f"pdf-sanitizer-test-{secrets.token_hex(4)}"
        command = sandbox.sandbox_command(name, TAG, ["python", "-I", "-c", PHOTO_PDF, str(pages)])
        result = subprocess.run(command, capture_output=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stderr)
        return self.write("photos.pdf", result.stdout)

    def test_many_large_photos_make_a_small_copy(self):
        # Stored lossless, these three take 30 MB, and a dozen noisier ones ran out of memory.
        path = self.photo_pdf(3)
        _, data = self.sanitize(path, "pdf", ocr=False)
        self.assertLess(len(data), 3 * 8 * 1024 * 1024)
        report = inspect_pdf(data)
        self.assertEqual((report["pages"], report["risky"]), (3, []))

    def test_large_photos_with_ocr_fit_in_memory_and_keep_their_text(self):
        path = self.photo_pdf(4)
        pages, data = self.sanitize(path, "pdf")
        self.assertEqual(pages, 4)
        self.assertIn(b"/DCTDecode", data)
        text = inspect_pdf(data)["text"]
        self.assertTrue("PHOTO 1" in text and "PHOTO 4" in text, text[:300])

    def rebuild_with(self, patch):
        """Run the real rebuild stage on a two-page document, with some of its code replaced."""
        code = f"import runpy, sys\nsys.argv = ['rebuild.py', *sys.argv[1:]]\nsys.path.insert(0, '/app')\n{patch}"
        path = self.write("long.pdf", fixtures.long_pdf(2))
        out = io.BytesIO()
        fake = lambda dpi, ocr, language: ["python", "-I", "-c", code, str(dpi), "ocr", language]  # noqa: E731
        with mock.patch.object(sandbox, "rebuild_argv", fake):
            outcome = sandbox.sanitize(path, out, "pdf", timeout=120)
        return outcome, inspect_pdf(out.getvalue())

    def test_page_that_takes_ocr_too_long_is_kept_without_text(self):
        # The grain of a bad photo once kept OCR busy for many minutes.
        outcome, report = self.rebuild_with("import rebuild; rebuild.OCR_SECONDS = 0; rebuild.main()")
        self.assertEqual((outcome.pages_without_text, report["pages"], report["text"].strip()), ("1, 2", 2, ""))

    def test_page_that_kills_ocr_is_kept_without_text(self):
        # Like a worker that runs out of memory. It once failed the whole document with a traceback.
        outcome, report = self.rebuild_with(
            "import os, rebuild\n"
            "real = rebuild.start_job\n"
            "def start_job(context, number, *rest):\n"
            "    job = real(context, number, *rest)\n"
            "    if number == 1: job.process.kill()\n"
            "    return job\n"
            "rebuild.start_job = start_job\n"
            "rebuild.main()"
        )
        self.assertEqual((outcome.pages_without_text, report["pages"]), ("1", 2))
        self.assertIn("Page 2 line 1", report["text"])

    def test_worker_that_dies_after_its_server_only_loses_its_text(self):
        # Nobody is left to tell how the worker ended. That once looked like broken OCR.
        outcome, report = self.rebuild_with(
            "import os, rebuild, signal\n"
            "real = rebuild.start_job\n"
            "def start_job(context, number, *rest):\n"
            "    job = real(context, number, *rest)\n"
            "    if number == 1:\n"
            "        os.kill(rebuild.forkserver._forkserver._forkserver_pid, signal.SIGKILL)\n"
            "        os.kill(job.process.pid, signal.SIGKILL)\n"
            "    return job\n"
            "rebuild.start_job = start_job\n"
            "rebuild.main()"
        )
        self.assertEqual((outcome.pages_without_text, report["pages"]), ("1", 2))
        self.assertIn("Page 2 line 1", report["text"])

    def test_server_that_dies_while_it_starts_a_worker_only_loses_one_text(self):
        outcome, report = self.rebuild_with(
            "import os, rebuild, signal, threading\n"
            "real = rebuild.start_job\n"
            "def start_job(context, number, *rest):\n"
            "    if number == 1:\n"
            "        server = rebuild.forkserver._forkserver._forkserver_pid\n"
            "        os.kill(server, signal.SIGSTOP)\n"  # it takes the request, and never answers
            "        threading.Timer(1, os.kill, (server, signal.SIGKILL)).start()\n"
            "    return real(context, number, *rest)\n"
            "rebuild.start_job = start_job\n"
            "rebuild.main()"
        )
        self.assertEqual((outcome.pages_without_text, report["pages"]), ("1", 2))
        self.assertIn("Page 2 line 1", report["text"])

    def test_slow_worker_is_stopped_even_when_its_server_is_gone(self):
        info = probe(
            "import json, multiprocessing, os, signal, sys, time\n"
            "sys.path.insert(0, '/app')\n"
            "import rebuild\n"
            "if __name__ == '__main__':\n"
            "    context = rebuild.start_worker_server()\n"
            "    rebuild.OCR_SECONDS = 0\n"
            "    job = rebuild.start_job(context, 1, 3000, 3000, os.urandom(27000000), 300, 'eng')\n"
            "    server = rebuild.forkserver._forkserver._forkserver_pid\n"
            "    os.kill(server, signal.SIGKILL)\n"
            "    os.waitid(os.P_PID, server, os.WEXITED | os.WNOWAIT)\n"
            "    multiprocessing.active_children()\n"  # looks at every worker, as starting one does
            "    page = rebuild.finish_job(job)\n"
            "    time.sleep(1)\n"
            # The worker now belongs to process 1 of the container, which is this one.
            "    pid, status = os.waitpid(job.process.pid, os.WNOHANG)\n"
            "    print(json.dumps({'page': page, 'stopped': pid != 0, 'signal': status}))"
        )
        self.assertEqual(info, {"page": None, "stopped": True, "signal": signal.SIGKILL})

    def test_finished_pdf_is_not_held_in_memory_twice(self):
        # Twelve grainy photos once got through OCR, and failed at the very last step.
        info = probe(
            "import json, os, resource, sys\n"
            "sys.path.insert(0, '/app')\n"
            "import pymupdf, rebuild\n"
            "used = lambda: resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024\n"
            "jpeg = pymupdf.Pixmap(pymupdf.csRGB, 3000, 3000, os.urandom(27000000), 0).tobytes('jpg')\n"
            "out = pymupdf.open()\n"
            "for i in range(20):\n"
            "    page = out.new_page(); page.insert_image(page.rect, stream=jpeg + bytes([i]))\n"
            "before = used()\n"
            "rebuild.write_pdf(out, open('/dev/null', 'wb'))\n"
            "print(json.dumps({'size': 20 * len(jpeg), 'extra': used() - before}))"
        )
        self.assertLess(info["extra"], info["size"] / 4)

    def test_running_out_of_memory_stops_a_worker_first(self):
        info = probe(
            "import json, os, sys, time\n"
            "sys.path.insert(0, '/app')\n"
            "import rebuild\n"
            "if __name__ == '__main__':\n"
            "    context = rebuild.start_worker_server()\n"
            "    server = rebuild.forkserver._forkserver._forkserver_pid\n"
            "    score = lambda pid: int(open(f'/proc/{pid}/oom_score_adj').read())\n"
            "    pipe, worker_end = context.Pipe()\n"  # it gets no pixels, so the worker waits
            "    worker = context.Process(target=rebuild.ocr_worker, args=(worker_end, 1, 1, 72, 'eng'), daemon=True)\n"
            "    worker.start()\n"
            "    end = time.monotonic() + 10\n"
            "    while score(worker.pid) <= score(server) and time.monotonic() < end: time.sleep(0.05)\n"
            "    print(json.dumps([score(os.getpid()), score(server), score(worker.pid)]))"
        )
        main, server, worker = info
        self.assertEqual((main, worker), (0, 1000))
        # Far enough below a worker that the server's own size cannot make up for it,
        # and high enough that a worker which has only just started goes before main.
        self.assertEqual(server, 900)

    def test_text_pages_stay_lossless(self):
        path = self.write("risky.pdf", fixtures.risky_pdf())
        for ocr in (True, False):
            with self.subTest(ocr=ocr):
                self.assertNotIn(b"/DCTDecode", self.sanitize(path, "pdf", ocr=ocr)[1])

    def test_broken_book_fails_with_a_plain_message(self):
        path = self.write("broken.pdf", b"%PDF-1.7\nthis is not really a pdf\n")
        with self.assertRaises(sandbox.SanitizeError) as caught:
            self.sanitize(path, "pdf")
        self.assertIn("could not open", str(caught.exception))


@unittest.skipUnless(READY, SKIP_REASON)
class CompromisedRendererTest(unittest.TestCase):
    """Pretend a bad book took over the renderer, and check the host holds."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.book = os.path.join(self.dir.name, "book.pdf")
        with open(self.book, "wb") as f:
            f.write(fixtures.risky_pdf())

    def run_with_renderer(self, code, **options):
        fake = lambda kind, dpi: ["python", "-I", "-c", code]  # noqa: E731
        with mock.patch.object(sandbox, "render_argv", fake):
            return sandbox.sanitize(self.book, io.BytesIO(), "pdf", **{"timeout": 120, **options})

    def test_warning_from_docker_does_not_make_a_document_look_damaged(self):
        code = (
            "import runpy, sys\n"
            "print('WARNING: Your kernel does not support swap limit capabilities', file=sys.stderr)\n"
            "sys.argv = ['render.py', 'pdf', '72']\n"
            "runpy.run_path('/app/render.py', run_name='__main__')"
        )
        self.assertEqual(self.run_with_renderer(code).reader_notes, [])

    def test_oversized_page_is_rejected(self):
        code = (
            "import sys; w = sys.stdout.buffer\n"
            "w.write(b'BCP1' + (1).to_bytes(4, 'big') + (50000).to_bytes(4, 'big') + (50000).to_bytes(4, 'big'))"
        )
        with self.assertRaises(sandbox.SanitizeError) as caught:
            self.run_with_renderer(code)
        self.assertIn("malformed", str(caught.exception))

    def test_all_blank_output_is_a_failure(self):
        # What a book the reader cannot really parse looks like (AZW3 did this).
        code = (
            "import sys; w = sys.stdout.buffer\n"
            "w.write(b'BCP1' + (1).to_bytes(4, 'big') + (20).to_bytes(4, 'big') + (10).to_bytes(4, 'big'))\n"
            "w.write(b'\\xff' * 600)"
        )
        with self.assertRaises(sandbox.SanitizeError) as caught:
            self.run_with_renderer(code)
        self.assertIn("blank", str(caught.exception))

    def test_terminal_escapes_in_errors_are_neutralised(self):
        code = "import sys; sys.stderr.write('\\x1b[2J\\x1b]0;owned\\x07 fake message\\n'); sys.exit(2)"
        with self.assertRaises(sandbox.SanitizeError) as caught:
            self.run_with_renderer(code)
        message = str(caught.exception)
        self.assertIn("fake message", message)
        self.assertNotIn("\x1b", message)
        self.assertNotIn("\x07", message)

    def test_stuck_renderer_is_stopped(self):
        names = []
        real_stage = sandbox.Stage

        def recording_stage(*args, **kwargs):
            stage = real_stage(*args, **kwargs)
            names.append(stage.name)
            return stage

        with mock.patch.object(sandbox, "Stage", recording_stage):
            with self.assertRaises(sandbox.SanitizeError) as caught:
                self.run_with_renderer("import time; time.sleep(600)", timeout=10)
        self.assertIn("nothing happened", str(caught.exception))
        for name in names:
            self.assertFalse(container_exists(name), f"{name} is still running")

    def test_renderer_that_only_looks_busy_is_stopped(self):
        # It sends data all the time, so it never looks stuck.
        code = (
            "import sys, time; w = sys.stdout.buffer\n"
            "w.write(b'BCP1' + (5000).to_bytes(4, 'big') + (10000).to_bytes(4, 'big') * 2)\n"
            "while True: w.write(bytes(2 ** 20)); w.flush(); time.sleep(1)"
        )
        started = time.monotonic()
        with self.assertRaises(sandbox.SanitizeError) as caught:
            self.run_with_renderer(code, timeout=10, max_time=15)
        self.assertIn("more than 0.25 minutes", str(caught.exception))
        self.assertGreater(time.monotonic() - started, 14)

    def test_stopping_while_docker_still_creates_the_container_leaves_none(self):
        # Docker finished creating it after the clean-up had already looked, or
        # after a signal had ended the docker client.
        stages = []

        def stop_early(number):
            for step in range(8):
                stage = sandbox.Stage("race", TAG, ["python", "-I", "-c", "import time; time.sleep(60)"])
                stages.append(stage)
                time.sleep(step * 0.03)
                if number:
                    stage.proc.send_signal(number)
                    time.sleep(0.3)
                stage.close()

        with ThreadPoolExecutor() as pool:
            list(pool.map(stop_early, (None, signal.SIGINT, signal.SIGTERM)))
        time.sleep(2)
        left = [stage.name for stage in stages if container_exists(stage.name)]
        for name in left:
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)
        self.assertEqual(left, [])

    def test_time_limit_follows_the_page_count(self):
        # The reader sends one page, then only looks busy.
        code = (
            "import sys, time; w = sys.stdout.buffer\n"
            "w.write(b'BCP1' + (9).to_bytes(4, 'big') + (1).to_bytes(4, 'big') * 2 + bytes(3))\n"
            "w.write((10000).to_bytes(4, 'big') * 2)\n"
            "while True: w.write(bytes(2 ** 20)); w.flush(); time.sleep(1)"
        )
        asked = []
        limit = lambda pages: asked.append(pages) or (3600 if pages == 1 else 6)  # noqa: E731
        with mock.patch.object(sandbox, "time_limit", limit), self.assertRaises(sandbox.SanitizeError) as caught:
            self.run_with_renderer(code)
        self.assertEqual(asked, [1, 9])
        self.assertIn("more than 0.1 minutes", str(caught.exception))

    def test_pages_without_ocr_are_packed_in_memory(self):
        # 20 plain colour pages of 27 MB each. All differ, or they are stored only once.
        code = (
            "import sys; w = sys.stdout.buffer\n"
            "w.write(b'BCP1' + (20).to_bytes(4, 'big'))\n"
            "for i in range(20): w.write((3000).to_bytes(4, 'big') * 2 + bytes([i, 0, 99]) * 9000000)"
        )
        with mock.patch.object(sandbox, "MEMORY", "350m"):
            self.assertEqual(self.run_with_renderer(code, ocr=False).pages, 20)

    def test_out_of_memory_says_so(self):
        code = "x = bytearray(3 * 1024 ** 3)"  # more than the 2 GB limit
        with self.assertRaises(sandbox.SanitizeError) as caught:
            self.run_with_renderer(code)
        self.assertIn("ran out of memory", str(caught.exception))

    def test_rebuild_out_of_memory_says_so(self):
        # The rebuild stage dies while the host still sends it pixels.
        fake = lambda dpi, ocr, language: ["python", "-I", "-c", "x = bytearray(3 * 1024 ** 3)"]  # noqa: E731
        with mock.patch.object(sandbox, "rebuild_argv", fake), self.assertRaises(sandbox.SanitizeError) as caught:
            sandbox.sanitize(self.book, io.BytesIO(), "pdf", timeout=120)
        self.assertIn("ran out of memory", str(caught.exception))


class ImageBuildTest(unittest.TestCase):
    """build_image() against a made-up Docker."""

    def build(self, before, after, exit_code=0):
        ids, removed = [before, after], []

        def run(command, **_):
            if command[:3] == ["docker", "image", "inspect"]:
                image = ids.pop(0)
                return mock.Mock(returncode=0 if image else 1, stdout=image + "\n")
            if command[:3] == ["docker", "image", "rm"]:
                removed.extend(command[3:])
            return mock.Mock(returncode=exit_code)

        with mock.patch.object(sandbox.subprocess, "run", run):
            built = sandbox.build_image("any")
        return built, removed

    def test_image_that_lost_its_name_is_removed(self):
        self.assertEqual(self.build("sha256:old", "sha256:new"), (True, ["sha256:old"]))

    def test_nothing_else_is_removed(self):
        self.assertEqual(self.build("", "sha256:new"), (True, []))
        self.assertEqual(self.build("sha256:same", "sha256:same"), (True, []))
        self.assertEqual(self.build("sha256:old", "", exit_code=1), (False, []))


class ImageAgeTest(unittest.TestCase):
    def age(self, output):
        with mock.patch.object(sandbox.subprocess, "run", return_value=mock.Mock(stdout=output)):
            return sandbox.image_age_days("any")

    def test_age_is_read_from_docker(self):
        built = datetime.now(timezone.utc) - timedelta(days=45, hours=1)
        self.assertEqual(self.age(built.strftime("%Y-%m-%dT%H:%M:%S.123456789Z\n")), 45)

    def test_unknown_age_is_none(self):
        self.assertIsNone(self.age(""))


@unittest.skipUnless(READY, SKIP_REASON)
class ImageContentTest(unittest.TestCase):
    def test_only_the_needed_packages_are_installed(self):
        info = probe(
            "import json; from importlib.metadata import distributions\n"
            "print(json.dumps(sorted(d.metadata['Name'].lower() for d in distributions())))"
        )
        self.assertEqual(info, ["pip", "pymupdf"])


class TimeLimitTest(unittest.TestCase):
    def test_long_documents_get_more_time(self):
        self.assertEqual([sandbox.time_limit(pages) for pages in (1, 360, 2000)], [3600, 3600, 20000])

    def test_a_claimed_page_count_cannot_buy_more_than_six_hours(self):
        self.assertEqual(sandbox.time_limit(sandbox.protocol.MAX_PAGES), 6 * 3600)


class LeftoversTest(unittest.TestCase):
    """remove_leftovers() against a made-up Docker."""

    def remove(self, listing, rm_error=None):
        removed = []

        def run(command, **_):
            if command[:2] == ["docker", "ps"]:
                return mock.Mock(stdout=listing)
            if rm_error:
                raise rm_error
            removed.extend(command[3:])

        with mock.patch.object(sandbox.subprocess, "run", run):
            sandbox.remove_leftovers()
        return removed

    def test_docker_that_does_not_answer_does_not_stop_the_run(self):
        # The error once ended every later run before it started.
        gone = f"abc {sandbox._owner(2 ** 22 + 1)}\n"
        self.assertEqual(self.remove(gone), ["abc"])
        self.assertEqual(self.remove(gone, subprocess.TimeoutExpired("docker", 60)), [])

    def test_containers_of_another_computer_or_distro_stay(self):
        home, pid = sandbox._home(), 2 ** 22 + 1  # above the highest process id
        boot, namespace = home.split("/")
        listing = (
            f"mine {home}/{pid}\n"
            f"running {home}/{os.getpid()}\n"
            f"computer 00000000-0000-0000-0000-000000000000/{namespace}/{pid}\n"
            f"distro {boot}/1/{pid}\n"
            f"strange {pid}\n"
        )
        self.assertEqual(self.remove(listing), ["mine"])


class LanguageTest(unittest.TestCase):
    def test_sanitize_refuses_a_language_that_is_not_installed(self):
        # Checked before any container starts, so no Docker is needed.
        with self.assertRaises(sandbox.SanitizeError) as caught:
            sandbox.sanitize("unused.pdf", io.BytesIO(), "pdf", language="eng+deu")
        self.assertIn("deu is not installed", str(caught.exception))


class DiskFull(io.BytesIO):
    """An output file on a disk with room for only 1,000 bytes."""

    def write(self, data):
        if self.tell() + len(data) > 1000:
            raise OSError(28, "No space left on device")
        return super().write(data)


@unittest.skipUnless(READY, SKIP_REASON)
class HostFileErrorTest(unittest.TestCase):
    """Errors on the host side are reported as they are, and quickly."""

    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)

    def sanitize(self, path, out):
        started = time.monotonic()
        with self.assertRaises(sandbox.SanitizeError) as caught:
            sandbox.sanitize(path, out, "pdf", timeout=120)
        self.assertLess(time.monotonic() - started, 60, "it waited for the timeout")
        return str(caught.exception)

    def test_full_disk_is_reported_for_short_and_long_documents(self):
        # A short document once came back as a "success" with a cut-off file.
        for name, data in (("short", fixtures.risky_pdf()), ("long", fixtures.long_pdf(20))):
            with self.subTest(name):
                path = os.path.join(self.dir.name, f"{name}.pdf")
                with open(path, "wb") as f:
                    f.write(data)
                message = self.sanitize(path, DiskFull())
                self.assertIn("Could not write the safe copy: No space left on device", message)

    def test_unreadable_document_is_reported(self):
        # A folder cannot be read as a file, like a document Windows has locked.
        message = self.sanitize(self.dir.name, io.BytesIO())
        self.assertIn("Could not read the document", message)


if __name__ == "__main__":
    unittest.main()
