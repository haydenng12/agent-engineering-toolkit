#!/bin/sh
set -eu
export GOTRUE_API_HOST=127.0.0.1 GOTRUE_API_PORT="$1" API_EXTERNAL_URL=http://127.0.0.1:18000
export GOTRUE_DB_DRIVER=postgres GOTRUE_DB_DATABASE_URL="postgres://supabase_auth_admin:$2@127.0.0.1:15432/postgres"
export DB_NAMESPACE=auth GOTRUE_DB_NAMESPACE=auth GOTRUE_DB_MIGRATIONS_PATH=/usr/local/etc/auth/migrations
export GOTRUE_SITE_URL=http://127.0.0.1:18000 GOTRUE_JWT_SECRET="$2" GOTRUE_JWT_EXP=3600
export GOTRUE_JWT_AUD=authenticated GOTRUE_JWT_DEFAULT_GROUP_NAME=authenticated GOTRUE_JWT_ADMIN_ROLES=service_role
export GOTRUE_EXTERNAL_EMAIL_ENABLED=true GOTRUE_MAILER_AUTOCONFIRM=true GOTRUE_DISABLE_SIGNUP=false
# Database initializes independently; only begin auth after its TCP listener exists.
for i in $(seq 1 60); do nc -z 127.0.0.1 15432 && break; sleep 0.5; done
exec /usr/local/bin/auth
