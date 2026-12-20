# Scripts that existed only on the netcup server

Copied from `/srv/knowledge/stack/modulo/deploy/oci` on 2026-12-21; they were never in
Git. They belong to the older manifest-based release flow (one JSON manifest with the
source revision and four image digests, `rollback.sh` to the previous manifest), which
`clusters/netcup-compose/release.sh` replaced. `deployment-manifest.json` is the last
manifest the server used. Kept for reuse, not run by CI.
