# ChargeFuzz 1.0.0 — lab-only OCPP security fuzzer.
# Multi-stage: build the wheel, then install it into a slim runtime.
# NOTE: not build-tested on the authoring machine (no Docker there);
# see DEPLOY.md. First `docker build` on your machine is the real test.
#
#   docker build -t chargefuzz:1.0.0 .
#   docker run --rm chargefuzz:1.0.0 attack
#   docker run --rm chargefuzz:1.0.0 attack --vulnerable

# ---- build stage ------------------------------------------------------
FROM python:3.12-slim AS builder

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build
COPY pyproject.toml README.md LICENSE MANIFEST.in ./
COPY chargefuzz ./chargefuzz

RUN pip install "setuptools>=77" wheel \
 && python -m pip wheel --no-build-isolation --no-deps --wheel-dir /dist .

# ---- runtime stage ----------------------------------------------------
FROM python:3.12-slim AS runtime

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

# Non-root user; /work is the writable home for report output
# (mount a host directory over /work/report-out to keep reports).
RUN groupadd --system chargefuzz \
 && useradd --system --gid chargefuzz --home-dir /work chargefuzz \
 && mkdir -p /work/report-out \
 && chown -R chargefuzz:chargefuzz /work

COPY --from=builder /dist/*.whl /tmp/
RUN pip install /tmp/*.whl && rm -f /tmp/*.whl

USER chargefuzz
WORKDIR /work

# CLI tool, no server to probe: --help exiting 0 proves the entry
# point and its imports are healthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD ["chargefuzz", "--help"]

ENTRYPOINT ["chargefuzz"]
CMD ["--help"]
