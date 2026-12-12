# Explicit qualification images; only exact resulting image IDs are approved.
FROM mysql:8.4 AS mysql-upstream
FROM mongo:7.0 AS mongo-upstream
FROM chrislusf/seaweedfs:4.57_full AS objects-upstream
FROM supabase/gotrue:v2.199.0 AS auth-upstream
FROM postgrest/postgrest:v12.2.3 AS rest-upstream
FROM scratch AS mysql
COPY --from=mysql-upstream / /
COPY mysql.sh /opt/aet/start.sh
FROM scratch AS mongo
COPY --from=mongo-upstream / /
COPY mongo.sh /opt/aet/start.sh
FROM scratch AS objects
COPY --from=objects-upstream / /
COPY objects.sh /opt/aet/start.sh
COPY objects-filer.toml /etc/seaweedfs/filer.toml
FROM python:3.12.10-slim-bookworm AS clients
RUN python -m pip install --no-cache-dir pymysql[rsa]==1.1.1 pymongo==4.13.2 boto3==1.38.46
FROM clients AS browser
RUN python -m pip install --no-cache-dir playwright==1.52.0 \
    && PLAYWRIGHT_BROWSERS_PATH=/opt/aet/browsers python -m playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*
FROM python:3.12.10-slim-bookworm AS supabase-db
RUN apt-get update && apt-get install -y --no-install-recommends postgresql-15 \
    && rm -rf /var/lib/apt/lists/* && useradd -u 65532 -U -M -s /usr/sbin/nologin aet
COPY supabase-db.sh /opt/aet/start.sh
FROM auth-upstream AS auth
COPY auth.sh /opt/aet/start.sh
FROM rest-upstream AS rest
FROM python:3.12.10-slim-bookworm AS gateway
COPY gateway.py /opt/aet/gateway.py
