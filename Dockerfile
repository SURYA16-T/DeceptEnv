# ---- Build Stage ----
FROM python:3.12-slim AS builder

WORKDIR /app
COPY pyproject.toml README.md LICENSE SECURITY.md ./
COPY src/ src/

RUN pip install --no-cache-dir --prefix=/install .

# ---- Runtime Stage ----
FROM python:3.12-slim

LABEL maintainer="DeceptEnv Authors"
LABEL description="Zero-privilege active deception, infostealer neutralization, and filter proxy"

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

# Non-root runtime user for security
RUN groupadd -r deceptenv && useradd -r -g deceptenv -m deceptenv

WORKDIR /home/deceptenv

COPY --from=builder /install /usr/local

RUN mkdir -p /home/deceptenv/.deceptenv_canaries && \
    chown -R deceptenv:deceptenv /home/deceptenv

USER deceptenv

# Unauthenticated liveness probe works even when DECEPTENV_DASHBOARD_TOKEN is set
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import http.client; c=http.client.HTTPConnection('127.0.0.1', 8080, timeout=3); c.request('GET', '/healthz'); r=c.getresponse(); raise SystemExit(0 if r.status == 200 else 1)" || exit 1

EXPOSE 8080 8888

ENTRYPOINT ["deceptenv"]
CMD ["dashboard"]
