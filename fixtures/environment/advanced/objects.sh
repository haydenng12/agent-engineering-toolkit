#!/bin/sh
set -eu
export HOME=/tmp AWS_ACCESS_KEY_ID=aetuser AWS_SECRET_ACCESS_KEY="$2"
mkdir /tmp/objects
exec /usr/bin/weed mini -dir=/tmp/objects -s3.port="$1"
