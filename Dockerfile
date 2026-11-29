# Invoice Service - hardened container image (Faza 3 / OPS)
#
#  * multi-stage build: compilers, pip and apt never reach the runtime image;
#  * distroless runtime (no shell, no package manager, minimal CVE surface);
#  * rootless: runs as the unprivileged "nonroot" user (UID/GID 65532);
#  * every base image is pinned by an immutable digest (supply-chain integrity);
#  * dependencies installed only from pre-built wheels verified against SHA-256 hashes;
#  * designed for a read-only root filesystem - writable state lives in /data and /tmp.

# ---------------------------------------------------------------- build stage ---
# Same Debian release and Python build (3.13) as the distroless runtime below.
FROM debian:13-slim@sha256:a72b4433de1cf7d6bae0c4cee74d0547f58601a643b3375f070c51600d63b6b2 AS build

ENV DEBIAN_FRONTEND=noninteractive \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1

# hadolint ignore=DL3008
RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 python3-venv \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt /tmp/requirements.txt

# --require-hashes : every artifact must match the lock file (tampered packages are rejected)
# --only-binary    : no source builds, i.e. no setup.py code executed at install time
# --no-deps        : the lock file is the complete dependency closure
RUN python3 -m venv /opt/venv \
 && /opt/venv/bin/pip install --require-hashes --no-deps --only-binary=:all: -r /tmp/requirements.txt \
 && /opt/venv/bin/pip uninstall -y pip \
 && find /opt/venv -type d -name "__pycache__" -prune -exec rm -rf {} +

COPY app /opt/service/app

# Pre-compile bytecode (the runtime filesystem is read-only) and prepare the data dir.
RUN python3 -m compileall -q -j 0 /opt/venv/lib /opt/service/app \
 && install -d -m 0700 /data /data/invoices

# -------------------------------------------------------------- runtime stage ---
FROM gcr.io/distroless/python3-debian13:nonroot@sha256:72de1dda9d4c52c370e2ef2d93c28e3e1a8193c92058b7dfa42bace38a83d114

ARG VERSION=dev
ARG VCS_REF=unknown
LABEL org.opencontainers.image.title="invoice-service" \
      org.opencontainers.image.description="Secure VAT invoice microservice (AI-Driven DevSecOps course project)" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${VCS_REF}"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    INVOICE_HOST=0.0.0.0 \
    INVOICE_PORT=8000 \
    INVOICE_DATABASE_PATH=/data/invoices.db \
    INVOICE_STORAGE_DIR=/data/invoices

# Code and libraries are owned by root and therefore read-only for the service user;
# only /data (database + PDFs) is writable, and only by the service user.
COPY --from=build --chown=0:0 /opt/venv /opt/venv
COPY --from=build --chown=0:0 /opt/service /opt/service
COPY --from=build --chown=65532:65532 /data /data

WORKDIR /opt/service
USER 65532:65532
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=3s --start-period=15s --retries=3 \
  CMD ["/opt/venv/bin/python", "-m", "app", "healthcheck"]

ENTRYPOINT ["/opt/venv/bin/python", "-m", "app"]
CMD ["serve"]
