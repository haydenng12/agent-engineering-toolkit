#!/bin/sh
set -eu
export PGRST_DB_URI="postgres://authenticator:$2@127.0.0.1:15432/postgres"
export PGRST_DB_SCHEMAS=public PGRST_DB_ANON_ROLE=anon PGRST_JWT_SECRET="$2" PGRST_SERVER_HOST=127.0.0.1 PGRST_SERVER_PORT="$1"
exec /usr/bin/postgrest
