#!/bin/sh
set -eu
export HOME=/tmp MINIO_ROOT_USER=aetuser MINIO_ROOT_PASSWORD="$2" MINIO_BROWSER=off
mkdir /tmp/objects
exec /usr/local/bin/minio server /tmp/objects --address "127.0.0.1:$1" --console-address 127.0.0.1:19091
