# Noesis and Metron on one host

The step before the cluster (OIKOS-002): the images that `apps/` pins, and the paths `/srv/packs` and
`/srv/data`. Moving to the cluster means copying `/srv/data`, not changing an application.
`clusters/netcup-compose` is the deployment that runs today; this does not replace it by itself.

1. Clone `noesis-packs` and set `PACKS_DIR` to the clone.
2. Create the data directories: `noesis` for user 10001, `metron` for user 1000. `DATA_DIR` is `/srv/data`
   unless you set it.

       sudo install -d -o 10001 -g 10001 /srv/data/noesis && sudo install -d -o 1000 -g 1000 /srv/data/metron

3. Write a token file, owned by user 10001 with mode 0600, and set `NOESIS_TOKENS` to it:
   `{"<at least 32 characters>": {"client_id": "praxis", "scopes": ["namespace:default:read"]}}`
4. `docker compose --env-file .env.compact up -d`, or `.env.expanded` on a larger machine.

Only Metron writes its tables; Noesis has them read-only. Noesis answers on `127.0.0.1:8100/mcp`.
`tests/cluster/compose.sh` starts both with `.env.compact` and checks this.
