# Sandbox image for pdf-sanitizer.
#
# It holds the two stages. The host runs each one in its own locked-down
# container with no network, no shared folders and no root.
#   render.py   opens the untrusted book and draws each page as raw pixels
#   rebuild.py  turns those pixels into a new PDF and adds OCR text
#
# Build it with:  ./pdf-sanitizer setup
FROM python:3.15-slim-bookworm@sha256:d774b04182cb28e408cc2857045ca7de23fcd4e813e901ea7c7038c0f43c8017

# The upgrade brings in security fixes newer than the base image. `setup`
# builds without Docker's cache, so running it again fetches the latest ones.
RUN apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends tesseract-ocr-eng \
 && rm -rf /var/lib/apt/lists/*

COPY container/requirements.txt /app/
RUN pip install --no-cache-dir --root-user-action=ignore --no-deps --require-hashes -r /app/requirements.txt

# OMP_THREAD_LIMIT=1: OCR runs one worker process per page, so each
# worker must stay on one thread.
ENV TESSDATA_PREFIX=/usr/share/tesseract-ocr/5/tessdata \
    OMP_THREAD_LIMIT=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY pdf_sanitizer/protocol.py container/render.py container/rebuild.py /app/

USER 65534:65534
WORKDIR /tmp
