#!/bin/sh
# The role and database of Authelia. PostgreSQL runs this for a new data directory; on an existing one:
#   ops/oikosctl compose exec -T postgres sh /docker-entrypoint-initdb.d/10-authelia.sh
set -eu

psql --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --set=ON_ERROR_STOP=1 \
  --set=password="$AUTHELIA_DB_PASSWORD" <<-'SQL'
	SELECT format('CREATE ROLE authelia LOGIN PASSWORD %L', :'password')
	WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authelia')\gexec
	SELECT 'CREATE DATABASE authelia OWNER authelia'
	WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'authelia')\gexec
SQL
