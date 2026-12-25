"""Ctrl+C, a closed window or a crash in the middle of a run leaves nothing behind.

Regression test: Ctrl+C once left the tool hung, a render container running,
and a half-written .part file. `docker rm -f` waited forever, because the
docker client was stuck handing over pixels that nobody read any more.
"""

import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

from pdf_sanitizer import sandbox
from tests import fixtures

ROOT = Path(__file__).resolve().parent.parent
READY = sandbox.docker_available() and sandbox.image_exists(sandbox.image_tag())


def sandbox_containers(pid):
    """The sandbox containers of one pdf-sanitizer process.

    Other runs (another test, a real run in a second window) are left out:
    container names carry the process id.
    """
    result = subprocess.run(
        ["docker", "ps", "-a", "--filter", "name=pdf-sanitizer-", "--format", "{{.Names}}"],
        capture_output=True, text=True,
    )
    return [name for name in result.stdout.split() if f"-{pid}-" in name]


# Runs the real command line, but with a reader that was taken over and never stops.
HIJACKED = f"""
import sys
sys.path.insert(0, {str(ROOT)!r})
from pdf_sanitizer import cli, sandbox
sandbox.render_argv = lambda kind, dpi: ["python", "-I", "-c", "import time; time.sleep(600)"]
sys.exit(cli.main(sys.argv[1:]))
"""


@unittest.skipUnless(READY, "needs Docker and a built sandbox: run ./pdf-sanitizer setup")
class InterruptTest(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.TemporaryDirectory()
        self.addCleanup(self.dir.cleanup)
        self.book = os.path.join(self.dir.name, "long.pdf")
        with open(self.book, "wb") as f:
            f.write(fixtures.long_pdf(80))

    def start(self, *command, **options):
        """Start a run and wait until both of its sandboxes are up."""
        # A terminal signals the whole process group, docker clients included.
        out_dir = tempfile.mkdtemp(dir=self.dir.name)
        proc = subprocess.Popen(
            [sys.executable, "-I", *command, "-o", out_dir, self.book],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, start_new_session=True, **options,
        )
        proc.out_dir = out_dir
        self.addCleanup(proc.stdout.close)
        self.addCleanup(self.remove_containers, proc.pid)
        deadline = time.monotonic() + 60
        while len(sandbox_containers(proc.pid)) < 2 and time.monotonic() < deadline:
            time.sleep(0.5)
        self.assertEqual(len(sandbox_containers(proc.pid)), 2, "the sandboxes never started")
        time.sleep(3)  # let pixels pile up in the pipes, as in the real bug
        return proc

    def remove_containers(self, pid):
        for name in sandbox_containers(pid):
            subprocess.run(["docker", "rm", "-f", name], capture_output=True)

    def check_clean_stop(self, proc, signal_number):
        os.killpg(proc.pid, signal_number)
        try:
            output, _ = proc.communicate(timeout=60)
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            self.fail("the tool was still running 60 seconds after the signal")
        self.assertEqual(proc.returncode, 128 + signal_number)
        self.assertIn(b"Stopped.", output)
        self.assertNotIn(b"Traceback", output)
        self.assertEqual(os.listdir(proc.out_dir), [])
        time.sleep(2)
        self.assertEqual(sandbox_containers(proc.pid), [])

    def test_ctrl_c_stops_cleanly(self):
        self.check_clean_stop(self.start(str(ROOT / "pdf-sanitizer")), signal.SIGINT)

    def test_closing_the_window_stops_even_a_hijacked_reader(self):
        # It once left the reader's container running with nothing to stop it.
        self.check_clean_stop(self.start("-c", HIJACKED), signal.SIGHUP)

    def test_kill_ends_a_run_that_would_wait_for_enter(self):
        # It once stayed at "Press Enter", and ignored every later kill too.
        keyboard, terminal = os.openpty()
        self.addCleanup(os.close, keyboard)
        self.addCleanup(os.close, terminal)
        proc = self.start("-c", HIJACKED, "--pause", stdin=terminal)
        self.check_clean_stop(proc, signal.SIGTERM)

    def test_nohup_run_outlives_the_terminal(self):
        proc = self.start("-c", HIJACKED, preexec_fn=lambda: signal.signal(signal.SIGHUP, signal.SIG_IGN))
        os.killpg(proc.pid, signal.SIGHUP)
        time.sleep(3)
        self.assertIsNone(proc.poll(), "it stopped with the terminal")
        self.assertEqual(len(sandbox_containers(proc.pid)), 2)
        self.check_clean_stop(proc, signal.SIGINT)

    def test_next_run_removes_what_a_crash_left_behind(self):
        crashed = self.start("-c", HIJACKED)
        running = self.start("-c", HIJACKED)
        os.killpg(crashed.pid, signal.SIGKILL)
        crashed.wait()
        self.assertNotEqual(sandbox_containers(crashed.pid), [])
        sandbox.remove_leftovers()
        self.assertEqual(sandbox_containers(crashed.pid), [])
        self.assertEqual(len(sandbox_containers(running.pid)), 2, "it stopped a run that was still going")
        self.check_clean_stop(running, signal.SIGTERM)


if __name__ == "__main__":
    unittest.main()
