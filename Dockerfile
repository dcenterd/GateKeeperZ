FROM python:3.12-slim

# ping: latency checks (setcap lets the non-root user run it). tzdata: the display time zone (the C library needs the system zone files).
RUN apt-get update \
 && apt-get install -y --no-install-recommends iputils-ping libcap2-bin openssl tzdata \
 && setcap cap_net_raw+ep "$(command -v ping)" \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --uid 1000 --create-home gatekeeperz \
 && install -d -o gatekeeperz -g gatekeeperz /data

WORKDIR /app
COPY requirements.txt constraints.txt ./
RUN pip install --no-cache-dir -r requirements.txt -c constraints.txt
COPY mikrotik_usage.py check_today.py ./
COPY gatekeeperz ./gatekeeperz

# Everything that must survive an update lives in /data. No router address or password belongs in the image.
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 \
    MT_DB=/data/usage.db MT_NETFLOW_DB=/data/netflow.db MT_BACKUP_DIR=/data/backups MT_DISK_PATH=/data
VOLUME /data
USER gatekeeperz
EXPOSE 8080/tcp 2055/udp

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["python", "-c", \
  "import os, ssl, urllib.request as u; s = 's' * (os.getenv('WEB_HTTPS', '1').strip() != '0'); u.urlopen('http' + s + '://127.0.0.1:' + os.getenv('WEB_PORT', '8080') + '/api/auth', timeout=4, context=ssl._create_unverified_context())"]
STOPSIGNAL SIGINT
CMD ["python", "mikrotik_usage.py"]
