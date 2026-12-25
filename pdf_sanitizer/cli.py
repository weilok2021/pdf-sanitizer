"""The pdf-sanitizer command.

    pdf-sanitizer setup            build the sandbox (needs internet once)
    pdf-sanitizer check FILE...    say what each file really is; opens nothing
    pdf-sanitizer FILE...          make a safe PDF copy of each document
    pdf-sanitizer install-menu     add the right-click entries to Windows:
                                   "Open with > pdf-sanitizer" and
                                   "Send to > Sanitize document"
    pdf-sanitizer remove-menu      remove them again
"""

import argparse
import os
import secrets
import signal
import sys
import time
from pathlib import Path

from . import filetype, sandbox, windows
from .text import safe

MAX_INPUT = 1024 * 1024 * 1024  # 1 GiB, the same limit as the sandbox
IMAGE_MAX_AGE = 30  # days before the user is asked to fetch security updates
STOP_SIGNALS = (signal.SIGHUP, signal.SIGTERM)

USAGE = """\
usage:
  pdf-sanitizer setup              build the sandbox (needs internet once)
  pdf-sanitizer check FILE...      say what each file really is; opens nothing
  pdf-sanitizer [options] FILE...  make a safe PDF copy of each document
  pdf-sanitizer install-menu       add "Open with > pdf-sanitizer" and
                                   "Send to > Sanitize document" to the
                                   Windows right-click menu
  pdf-sanitizer remove-menu        remove them again

options:
  -o, --out-dir DIR   where to save the safe copies (default: next to each document)
  --dpi N             picture sharpness, 72 to 300 (default: 150)
  --no-ocr            skip OCR; faster, but the text is not searchable
  --lang CODE         OCR language (default: eng; only eng is installed)
  --timeout SECONDS   stop when nothing happens for this long (default: 300)
  --max-time MINUTES  stop when one document takes longer than this
                      (default: 60, or up to 360 for a document over 360 pages)
  --force             replace a safe copy that already exists

The menu entries add --from-windows (the files are Windows paths) and
--pause (keep the window open until you press Enter).
"""


def _parse_sanitize(argv):
    parser = argparse.ArgumentParser(prog="pdf-sanitizer", add_help=False, usage=USAGE)
    parser.add_argument("files", nargs="+")
    parser.add_argument("-o", "--out-dir")
    parser.add_argument("--dpi", type=int, default=150)
    parser.add_argument("--no-ocr", action="store_true")
    parser.add_argument("--lang", default="eng")
    parser.add_argument("--timeout", type=int, default=300)
    parser.add_argument("--max-time", type=int)
    parser.add_argument("--force", action="store_true")
    parser.add_argument("--from-windows", action="store_true")
    parser.add_argument("--pause", action="store_true")
    args = parser.parse_args(argv)
    if not 72 <= args.dpi <= 300:
        parser.error("--dpi must be between 72 and 300")
    if args.timeout < 10:
        parser.error("--timeout must be at least 10 seconds")
    if args.max_time is not None and args.max_time < 1:
        parser.error("--max-time must be at least 1 minute")
    try:
        sandbox.check_language(args.lang)  # sanitize() checks again; this says it before any work
    except sandbox.SanitizeError as e:
        parser.error(f"--lang: {e}")
    return args


def _say(line=""):
    print(line, flush=True)


def _report(shown, verdict):
    """shown: the file's name, already made safe to print.

    The reason and warnings can quote parts of the name or names inside a
    ZIP file, which an attacker chose. They go through safe() too.
    """
    _say(f"{shown}: {safe(verdict.what)}")
    for warning in verdict.warnings:
        _say(f"  warning: {safe(warning)}")
    _say(f"  {safe(verdict.reason)}")


def cmd_check(paths):
    all_ok = True
    for path in paths:
        verdict = filetype.inspect(path)
        _report(safe(path), verdict)
        all_ok = all_ok and verdict.ok
    return 0 if all_ok else 1


def cmd_setup():
    if not sandbox.docker_available():
        _say("Docker is not running. Start Docker Desktop, then try again.")
        return 1
    tag = sandbox.image_tag()
    _say(f"Building the sandbox image {tag} ...")
    if not sandbox.build_image(tag):
        _say("The build failed. See the Docker output above.")
        return 1
    old = sandbox.remove_old_images(tag)
    if old:
        _say(f"Removed {len(old)} old sandbox image(s).")
    _say("Done. You can now sanitize documents.")
    return 0


def _shown(path, args):
    """The path as the user knows it: Windows style when they came from Windows."""
    if args.from_windows:
        return safe(windows.to_windows_path(path))
    return safe(str(path))


def _copy_warnings(outcome):
    """What the user should know about a safe copy that was made but may lack something."""
    warnings = []
    blank = outcome.blank_pages
    if blank:
        shown = ", ".join(map(str, blank[:10]))
        if len(blank) > 10:
            shown += f" and {len(blank) - 10} more"
        warnings.append(f"These pages came out blank: {shown}. If they should not be, the original is damaged there.")
    if outcome.pages_without_text:
        warnings.append(
            f"You cannot search or copy text on these pages: {outcome.pages_without_text}."
            " They were too much for OCR, for example a very grainy photo."
        )
    if outcome.reader_notes:
        warnings.append(
            f"The reader met problems in the original, so something may be missing. The last one: {outcome.reader_notes[-1]}"
        )
    return warnings


class _Progress:
    """The "page 3/80" line. It rewrites itself, so it has no line end until the last page."""

    def __init__(self, stream=None):
        self.stream = stream or sys.stderr
        self.open = False

    def page(self, number, total):
        if self.stream.isatty():
            self.open = number != total
            print(f"\r  page {number}/{total}", end="" if self.open else "\n", file=self.stream, flush=True)

    def end(self):
        """End an unfinished line, so the next message starts on its own line."""
        if self.open:
            print(file=self.stream, flush=True)
            self.open = False


def _file_id(path):
    """Which file a path really is: two names for one file give the same id."""
    info = os.stat(path)
    return info.st_dev, info.st_ino


def _sanitize_one(path, args, made):
    """Sanitize one document. `made` holds the file ids of the safe copies this run wrote."""
    verdict = filetype.inspect(path)
    _report(_shown(path, args), verdict)
    if not verdict.ok:
        return False
    if os.path.getsize(path) > MAX_INPUT:
        _say("  Skipped: the file is larger than 1 GiB.")
        return False

    src = Path(path)
    out_dir = Path(args.out_dir) if args.out_dir else src.parent
    final = out_dir / f"{src.stem}.safe.pdf"
    # Ask the file system, not the name: in a Windows folder (/mnt/c),
    # book.safe.pdf finds the Book.safe.pdf this run already made.
    if final.exists() and _file_id(final) in made:
        _say(f"  Skipped: this run already made {_shown(final, args)} from another file with the same name.")
        return False
    if final.exists() and not args.force:
        _say(f"  Skipped: {_shown(final, args)} already exists. Use --force to replace it.")
        return False

    # A short name: the document's own name can already be near the 255 limit.
    part = out_dir / f".pdf-sanitizer-{secrets.token_hex(4)}.part"
    progress = _Progress()
    started = time.monotonic()
    try:
        with open(part, "xb") as out_file:
            outcome = sandbox.sanitize(
                str(src), out_file, verdict.kind,
                dpi=args.dpi, ocr=not args.no_ocr, language=args.lang,
                timeout=args.timeout, max_time=args.max_time and args.max_time * 60, on_page=progress.page,
            )
        with open(part, "rb") as f:
            if f.read(5) != b"%PDF-":
                raise sandbox.SanitizeError("The rebuild step did not produce a PDF.")
        os.replace(part, final)
    except sandbox.SanitizeError as e:
        progress.end()
        _say(f"  Failed: {e}")
        return False
    except OSError as e:
        # For example a folder you cannot write to. The other files still run.
        progress.end()
        reason = safe(e.strerror or str(e))
        if str(e.filename) in (str(part), str(final)):
            _say(f"  Failed: could not write the safe copy: {reason}")
        else:
            _say(f"  Failed: {reason}")
        return False
    finally:
        try:
            part.unlink(missing_ok=True)
        except OSError:
            pass

    made.add(_file_id(final))
    size_mb = final.stat().st_size / (1024 * 1024)
    seconds = time.monotonic() - started
    _say(f"  Safe copy: {_shown(final, args)} ({outcome.pages} pages, {size_mb:.1f} MB, {seconds:.0f} s)")
    for warning in _copy_warnings(outcome):
        _say(f"  warning: {warning}")
    return True


class _Stopped(KeyboardInterrupt):
    """A stop signal arrived. The exit code is the usual one: 128 plus its number."""

    def __init__(self, number):
        super().__init__()
        self.code = 128 + number


def _stop_like_ctrl_c(stop_signal, _frame):
    """Closing the window (SIGHUP) or `kill` (SIGTERM) cleans up as Ctrl+C does."""
    for number in STOP_SIGNALS:
        signal.signal(number, signal.SIG_IGN)  # a second one must not break off the clean-up
    raise _Stopped(stop_signal)


def _catch_stop_signals():
    for number in STOP_SIGNALS:
        # `nohup` ignores SIGHUP on purpose, so that the run outlives the terminal.
        if signal.getsignal(number) != signal.SIG_IGN:
            signal.signal(number, _stop_like_ctrl_c)


def cmd_sanitize(argv):
    args = _parse_sanitize(argv)
    _catch_stop_signals()
    try:
        return _sanitize_all(args)
    except KeyboardInterrupt as e:
        # The sandbox and the half-written file are cleaned up on the way out.
        try:
            _say("\nStopped. The file in progress has no safe copy.")
        except OSError:
            pass  # the window is gone
        return e.code if isinstance(e, _Stopped) else 130


def _sanitize_all(args):
    if args.out_dir and not Path(args.out_dir).is_dir():
        _say(f"The folder {safe(args.out_dir)} does not exist.")
        return 1
    if not sandbox.docker_available():
        _say("Docker is not running. Start Docker Desktop, then try again.")
        return 1
    if not sandbox.image_exists(sandbox.image_tag()):
        _say("The sandbox is not built yet, or the code changed since it was built.")
        _say("Run: pdf-sanitizer setup")
        return 1

    age = sandbox.image_age_days(sandbox.image_tag())
    if age is not None and age > IMAGE_MAX_AGE:
        _say(f"The sandbox is {age} days old. To get security updates, run git pull in its folder, then: pdf-sanitizer setup\n")

    sandbox.remove_leftovers()
    results = []
    made = set()
    for path in args.files:
        if args.from_windows:
            try:
                path = windows.to_wsl_path(path)
            except windows.IntegrationError as e:
                _say(f"{safe(path)}: {e}")
                results.append(False)
                continue
        results.append(_sanitize_one(path, args, made))
        _say()
    done = sum(results)
    _say(f"{done} of {len(results)} sanitized.")
    return 0 if all(results) else 1


def cmd_install_menu():
    if not windows.in_wsl():
        _say("The right-click menu needs Windows with WSL, and this is not WSL.")
        return 1
    entry = Path(__file__).resolve().parent.parent / "pdf-sanitizer"
    distro = os.environ["WSL_DISTRO_NAME"]
    try:
        windows.install_open_with(entry, distro)
        windows.install_shortcut(entry, distro)
    except windows.IntegrationError as e:
        _say(f"Could not add the menu entries: {e}")
        return 1
    endings = ", ".join(windows.EXTENSIONS)
    _say("Added. In File Explorer, right-click a document, then choose:")
    _say(f"  Open with > {windows.APP_NAME}")
    _say(f"    for one file ({endings})")
    _say("  Send to > Sanitize document")
    _say("    for many files at once; on Windows 11 it is under 'Show more options'")
    _say("Your default app for opening PDFs does not change.")
    _say("If no other app opens an ebook ending, double-clicking such a file now makes a safe copy.")
    _say("Docker Desktop must be running when you use them.")
    return 0


def cmd_remove_menu():
    if not windows.in_wsl():
        _say("The right-click menu needs Windows with WSL, and this is not WSL.")
        return 1
    try:
        had_open_with = windows.remove_open_with()
        path = windows.remove_shortcut()
    except windows.IntegrationError as e:
        _say(f"Could not remove the menu entries: {e}")
        return 1
    if had_open_with:
        _say(f"Removed Open with > {windows.APP_NAME}")
    if path:
        _say("Removed Send to > Sanitize document")
    if not (had_open_with or path):
        _say("The menu entries were not there.")
    return 0


def _wait_for_enter():
    try:
        input("\nPress Enter to close this window.")
    except (EOFError, KeyboardInterrupt, OSError):  # OSError: the window is gone
        pass


def main(argv):
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(USAGE, end="")
        return 0 if argv else 2
    if argv[0] == "setup":
        return cmd_setup()
    if argv[0] == "check":
        if len(argv) < 2:
            print(USAGE, end="")
            return 2
        return cmd_check(argv[1:])
    if argv[0] == "install-menu":
        return cmd_install_menu()
    if argv[0] == "remove-menu":
        return cmd_remove_menu()
    if "--pause" not in argv:
        return cmd_sanitize(argv)
    # Opened from the Windows menu: keep the window open, even after a crash,
    # so the user can read what happened.
    try:
        code = cmd_sanitize(argv)
    except SystemExit as e:  # a wrong option
        code = e.code
    except Exception:
        import traceback

        traceback.print_exc()
        code = 1
    if code not in [128 + number for number in STOP_SIGNALS]:  # after a stop signal, just end
        _wait_for_enter()
    return code
