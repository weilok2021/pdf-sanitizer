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
