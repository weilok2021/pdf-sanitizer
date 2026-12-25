# Reliability and security fixes (2026-12-24)

Branch `fix/reliability-and-security`. A review of the whole repo tried attacks and damaged files that the tests did not cover. Every fix below has a test that fails on the old code, unless noted.

| Problem | Check | Fix |
|---|---|---|
| A slightly damaged document was refused as "may be malicious. Delete it." | Reproduced on 4 of 9 small flaws. PyMuPDF prints MuPDF's warnings to stdout, between the pixels. | `protocol.take_stdout()` keeps a private stdout for the data and sends every other print to stderr. The CLI names blank pages and repeats the last reader warning. |
| Closing the window left a container and a `.part` file | Reproduced with SIGHUP and with a real console window on Windows. | SIGHUP and SIGTERM clean up as Ctrl+C does. |
| A crash (SIGKILL) left containers running | Reproduced. | Containers carry an owner label (pid namespace and pid). The next run removes those whose owner is gone. |
| A run that failed very early could leave a container that never started | Seen once after a full test run, then reproduced. Docker was still creating it when the clean-up looked. | `Stage.kill()` looks again for up to 2 seconds. |
| A reader that keeps sending data never timed out | Reproduced: `timeout=10` still ran after 45 s. | `--max-time`, 60 minutes per document by default. |
| 12 phone photos in a 2 MB PDF ran out of memory | Reproduced, with and without OCR. | At most 192 MB of pixels in the OCR queue; photo pages stored as JPEG. |
| The image was behind on updates, even when freshly built | 18 Debian updates waiting; PyMuPDF two releases old; its dependencies not pinned. | `apt-get upgrade`, `docker build --no-cache`, PyMuPDF 2.3 pinned by hash and installed with `--no-deps`, a reminder after 30 days. Checked by hand: 0 updates waiting. |
| A crafted ZIP used host memory | Reproduced: 20 MB file, 228 MB of memory. | The list of files is capped at 4 MB. |

## Decisions

- **`--no-deps` for PyMuPDF.** Version 2 pulls in onnxruntime, numpy, networkx and others for features this tool never uses. Without them the image went from 634 MB to 400 MB.
- **JPEG only when it is under a third of the lossless size.** This keeps the v1 decision for text pages: they stay lossless.

## Measured

- Rebuild memory for two pages, with OCR: 1,046 MB for phone photos, 1,878 MB for the largest page allowed (10,000 x 10,000 pixels). The limit is 2 GB, so there is little room left at the top.
- Text speed, 20 pages, one run each: 9 s before and 10 s after at 150 DPI, 13 s and 15 s at 300 DPI.

## Loose ends

- After a SIGKILL the hidden `.part` file stays in the output folder.
- No gVisor yet, no CI, no version numbers.
- FB2 and CBZ are still untested on real files.
- Docker Engine without Docker Desktop should work, but is not tested.

## Code review of this branch (2026-12-25)

A review by another agent reported 11 findings. All were right. Each was checked before fixing, and each fix has its own commit (finding 1 has two). New tests for 1, 2, 4, 5 and 6 were run on the code before the fix, and failed there.

| # | Finding | Check | Fix |
|---|---|---|---|
| 5 | A crafted EPUB used gigabytes on the host, even with `check` | Worse than reported: a file under 1 KB used 800 MB. `zf.read()` unpacks the whole entry before it looks at the size. | Read 100 bytes. Refuse methods other than stored and deflate for that entry. |
| 1 | Grainy photos with OCR ran out of memory, and showed a traceback | Traceback reproduced with an 800 MB limit. At 2 GB, one page of pure noise kept OCR busy for over 3 minutes. | One OCR process per page, with a 60-second limit. A page that is too slow or too big keeps its picture and loses its text, and the tool names it. See below for the second half. |
| 2 | Stopping a run as it starts left a container | Reproduced: 9 of 30 starts. The docker client ends with 130 or 143, which looked like a normal end. | Only codes below 125, and 137, count as ended. |
| 3 | A clean-up that timed out ended every later run | Reproduced with a made-up Docker. | It is caught, and left for the next run. |
| 4 | `nohup` runs stopped with the terminal | Reproduced. | A signal that is already ignored stays ignored. |
| 6 | With `--pause`, `kill` was ignored | Reproduced. | A stop signal ends the run without waiting. The exit code is now 128 plus the signal's number. |
| 7 | Docker's own warnings made documents look damaged | Reproduced with a made-up warning. | Only lines from MuPDF count. |
| 8 | An hour is too short for a very long book on a slow laptop | Estimated from the speed findings in the v1 notes: 43 minutes for 2,000 pages on 4 cores. | An hour, or 10 seconds a page. |
| 9 | `setup` could leave the replaced image behind | From the code. This PC uses the newer image store, which does not. Tested only with a made-up Docker. | The replaced image is removed by its id. |
| 10 | Two computers on one Docker server could remove each other's containers | From the code. | The owner label also holds the boot id. |
| 11 | `setup` alone never updates PyMuPDF | Right, and `git pull` only helps when someone changes the pinned version. | Dependabot, and the reminder names both steps. |

### Finding 1 needed a second fix

The first fix passed with two photos and still failed with twelve. Pages kept without OCR stayed in memory unpacked, about 150 MB each, so the main process itself ran out at page 9. Four changes, all in `rebuild.py`:

- Each page without OCR is packed as soon as it is added. This is the one that mattered: 40 MB a page instead of 150.
- The finished PDF goes out in pieces. `tobytes()` built it a second time in memory: 1,627 MB against 925 MB in a trial with 12 large pages.
- A worker is marked as the first to stop when memory runs out from the moment it starts, not a little later.
- Fewer copies of the pixels: the lossless size is only counted, and the pixels go to the worker through the pipe.

Measured with OCR on, 2 GB limit:

| Document | Time | Peak memory |
|---|---|---|
| 60 text pages | 21 s (18 to 28 s before, depending on what else ran), and the copy has the same size | 479 MB |
| 12 grainy A4 pages | 3 s | 566 MB |
| 12 realistic large photos | 69 s (90 s before) | 918 MB |
| 12 large photos of pure noise, through the real tool | 874 s; every page without searchable text | 1,915 MB |

The last one is the worst case, and failed before. Its copy is 471 MB, from a 12 MB file: noise does not compress.

Loose ends: About 50 large pages of pure noise would reach the one-hour limit, at 73 s each. `--no-ocr` or a higher `--max-time` gets them through. Dependabot only starts once this is on the default branch on GitHub, and there is no CI to test its pull requests. Run `setup` and the tests before merging one.

## Second code review (2026-12-25)

Two findings, both right. A third problem turned up while fixing the first. Each fix has a test that failed on the code before it.

| Finding | Check | Fix |
|---|---|---|
| When the server that starts the OCR workers died, the whole document failed instead of one page losing its text | Reproduced by killing the server: "OCR failed on page 1", or a traceback. Its stop score was the same as a worker's, so Linux could pick it. | The server's score is 900, and each worker sets its own to 1000. A worker that ended in an unknown way (255), or never started, only costs its page the text. |
| A worker over its 60 seconds kept running when its server was gone | Reproduced. `Process.kill()` does nothing once multiprocessing has noted the worker as ended. | The worker is stopped by its process id. |
| A hijacked reader could promise 5,000 pages and get almost 14 hours | Reproduced with a made-up reader. | At most 6 hours. See below. |

### The time limit needed a second fix

A third review looked at these fixes, and found the time limit a bad trade. Counting only the pages that arrived could stop a real 2,000-page book after an hour if it began with slow scans, and a hijacked reader still got 13.9 hours by sending 4,999 tiny pages first. The limit follows the promised page count again, but never goes over 6 hours without `--max-time`. At 4 seconds a page, the most pages allowed (5,000) take 5.6 hours.

Loose end: A hijacked reader can still get those 6 hours by promising enough pages.
