#!/bin/sh
set -eu

: "${SENTINEL_APP_PASSWORD:?SENTINEL_APP_PASSWORD must be set}"

psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  --set=ON_ERROR_STOP=1 --set=app_password="$SENTINEL_APP_PASSWORD" <<'SQL'
SELECT format(
  'CREATE ROLE sentinel_app LOGIN PASSWORD %L NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS',
  :'app_password'
) \\gexec
ALTER DATABASE sentinel OWNER TO sentinel_app;
GRANT CONNECT ON DATABASE sentinel TO sentinel_app;
SQL
