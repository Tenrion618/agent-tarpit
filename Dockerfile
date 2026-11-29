FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app \
    TARPIT_LOG=/app/logs/trapped_sessions.jsonl

WORKDIR /app

# Dependencies first so the layer is cached across source edits.
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Application code and the static dashboard.
COPY app /app/app
COPY dashboard /app/dashboard
COPY LICENSE /app/LICENSE

# Non-root runtime user. UID is fixed so bind-mounted logs can be pre-owned.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin tarpit \
    && install -d -o tarpit -g tarpit -m 0775 /app/logs \
    && chown -R tarpit:tarpit /app

# docker-compose overrides this with TARPIT_UID/TARPIT_GID so a bind-mounted
# ./logs stays writable for the host user.
USER tarpit

EXPOSE 8080 9090

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health', timeout=3).read()"

CMD ["python", "-m", "app.main"]
