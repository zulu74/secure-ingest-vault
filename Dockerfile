# syntax=docker/dockerfile:1
# Stage 1: build a wheel with pinned dependencies. Nothing from this stage ships except the wheels.
FROM python:3.12-slim AS build
WORKDIR /src
COPY requirements.txt pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt . 

# Stage 2: minimal runtime. No compiler, no pip cache, no shell tricks, non-root user.
FROM python:3.12-slim
# Pick up OS security fixes published after the base image was built.
RUN apt-get update \
 && apt-get upgrade -y --no-install-recommends \
 && rm -rf /var/lib/apt/lists/*
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    VAULT_DATA_DIR=/data \
    VAULT_AUDIT_DIR=/audit \
    VAULT_KEY_DIR=/keys \
    VAULT_POLICY_DIR=/policies
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin vault \
 && mkdir -p /data /audit /keys /policies \
 && chown 10001:10001 /data /audit
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links=/wheels secure-ingest-vault \
 && rm -rf /wheels
COPY policies /policies
USER 10001:10001
ENTRYPOINT ["vault"]
CMD ["--help"]
