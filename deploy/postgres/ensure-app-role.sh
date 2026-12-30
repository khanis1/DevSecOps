#!/bin/sh
set -eu

: "${SENTINEL_APP_PASSWORD:?SENTINEL_APP_PASSWORD must be set}"

psql --host postgres --username sentinel_admin --dbname sentinel \
  --set=ON_ERROR_STOP=1 --set=app_password="$SENTINEL_APP_PASSWORD" <<'SQL'
SELECT format(
  'CREATE ROLE sentinel_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
  :'app_password'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sentinel_app')
\gexec
ALTER ROLE sentinel_app WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS PASSWORD :'app_password';
ALTER DATABASE sentinel OWNER TO sentinel_app;
GRANT CONNECT ON DATABASE sentinel TO sentinel_app;
SQL
