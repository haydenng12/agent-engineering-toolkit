# Explicit qualification images; only exact resulting image IDs are approved.
FROM mysql:8.4 AS mysql-upstream
FROM mongo:7.0 AS mongo-upstream
FROM minio/minio:RELEASE.2025-04-22T22-12-26Z AS minio-upstream
FROM supabase/gotrue:v2.199.0 AS auth-upstream
FROM postgrest/postgrest:v12.2.3 AS rest-upstream
FROM scratch AS mysql
COPY --from=mysql-upstream / /
COPY mysql.sh /opt/aet/start.sh
FROM scratch AS mongo
COPY --from=mongo-upstream / /
COPY mongo.sh /opt/aet/start.sh
FROM python:3.12.10-slim-bookworm AS minio
COPY --from=minio-upstream /usr/bin/minio /usr/local/bin/minio
COPY minio.sh /opt/aet/start.sh
FROM python:3.12.10-slim-bookworm AS browser
RUN python -m pip install --no-cache-dir playwright==1.52.0 pymysql==1.1.1 pymongo==4.13.2 boto3==1.38.46 \
    && PLAYWRIGHT_BROWSERS_PATH=/opt/aet/browsers python -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
FROM python:3.12.10-slim-bookworm AS supabase-db
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-15 \
    && rm -rf /var/lib/apt/lists/* && useradd -u 65532 -U -M -s /usr/sbin/nologin aet
COPY supabase-db.sh /opt/aet/start.sh
FROM auth-upstream AS auth
COPY auth.sh /opt/aet/start.sh
FROM rest-upstream AS rest
COPY rest.sh /opt/aet/start.sh
FROM python:3.12.10-slim-bookworm AS gateway
COPY gateway.py /opt/aet/gateway.py
