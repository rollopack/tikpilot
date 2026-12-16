# ---------------------------------------------------------------------------
# Tikpilot² minimal image based on python:3.12-slim
# ---------------------------------------------------------------------------
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    DATA_DIR=/data

WORKDIR /app

# Ping supports availability checks when a router does not answer the API.
# python:3.12-slim does not include it, so install iputils for the monitor.
RUN apt-get update \
    && apt-get install -y --no-install-recommends iputils-ping \
    && rm -rf /var/lib/apt/lists/*

# Install dependencies in a separate layer to speed up rebuilds after code edits.
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Keep project and inherited-code license notices in the runtime image.
COPY LICENSE LICENSE-MIT ./

COPY app/       ./app/
COPY templates/ ./templates/
COPY static/    ./static/

# Data directory for SQLite, encryption keys, and backups (mounted as a volume).
RUN mkdir -p /data/backups
VOLUME ["/data"]

EXPOSE 8080

# Health check for Docker Compose and orchestrators. Check /healthz rather than
# /login: the login page may render even when the database is unavailable.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=4).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", "--no-proxy-headers", "--host", "0.0.0.0", "--port", "8080"]
