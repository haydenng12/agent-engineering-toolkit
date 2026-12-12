#!/bin/sh
set -eu
export PATH=/usr/lib/postgresql/15/bin:/usr/local/bin:/usr/bin:/bin HOME=/tmp
port=$1
secret=$2
mkdir /tmp/pg
printf '%s' "$secret" > /tmp/pw
initdb -D /tmp/pg -U postgres --auth-local=trust --auth-host=scram-sha-256 --pwfile=/tmp/pw --no-locale
rm /tmp/pw
pg_ctl -D /tmp/pg -o "-h '' -k /tmp -p $port" -w start
psql -h /tmp -p "$port" -U postgres -v ON_ERROR_STOP=1 <<SQL
CREATE ROLE anon NOLOGIN;
CREATE ROLE authenticated NOLOGIN;
CREATE ROLE service_role NOLOGIN BYPASSRLS;
CREATE ROLE authenticator LOGIN NOINHERIT PASSWORD '$secret';
GRANT anon, authenticated, service_role TO authenticator;
CREATE ROLE supabase_auth_admin LOGIN CREATEROLE PASSWORD '$secret';
CREATE SCHEMA auth AUTHORIZATION supabase_auth_admin;
ALTER ROLE supabase_auth_admin SET search_path TO auth,public;
GRANT USAGE ON SCHEMA auth TO anon,authenticated,service_role;
CREATE FUNCTION auth.uid() RETURNS uuid LANGUAGE sql STABLE AS \$\$ SELECT (nullif(current_setting('request.jwt.claims',true),'')::jsonb->>'sub')::uuid \$\$;
ALTER FUNCTION auth.uid() OWNER TO supabase_auth_admin;
CREATE TABLE public.notes(id uuid DEFAULT gen_random_uuid() PRIMARY KEY, owner uuid NOT NULL, body text NOT NULL);
ALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;
GRANT SELECT,INSERT ON public.notes TO anon,authenticated;
CREATE POLICY own_notes_read ON public.notes FOR SELECT TO authenticated USING (owner=auth.uid());
CREATE POLICY own_notes_write ON public.notes FOR INSERT TO authenticated WITH CHECK (owner=auth.uid());
SQL
pg_ctl -D /tmp/pg -m fast -w stop
exec postgres -D /tmp/pg -h 127.0.0.1 -p "$port" -k /tmp -c shared_buffers=16MB -c max_connections=20
