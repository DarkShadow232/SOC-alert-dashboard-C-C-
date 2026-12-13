# syntax=docker/dockerfile:1.7
FROM python:3.12-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    KESTREL_DATABASE_URL=sqlite:////data/kestrel.db

WORKDIR /srv/kestrel

# System user with a fixed UID so Kubernetes runAsNonRoot can enforce it.
RUN groupadd --gid 10001 kestrel \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin kestrel

COPY requirements.txt ./
RUN pip install --requirement requirements.txt

COPY app ./app

RUN mkdir -p /data && chown -R 10001:10001 /srv/kestrel /data

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=20s --timeout=3s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/healthz', timeout=2).status == 200 else 1)"

CMD ["uvicorn", "app.main:app", \
     "--host", "0.0.0.0", "--port", "8000", \
     "--proxy-headers", "--forwarded-allow-ips", "*", \
     "--no-server-header"]
