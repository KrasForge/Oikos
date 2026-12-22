# ops-mcp

An MCP server (streamable HTTP, `https://ops-mcp.oikos.internal/mcp`) with which an agent can look at the
cluster, and propose changes to it without making any.

| Tool | Reads | Bounds |
|---|---|---|
| `get_argocd_sync_status` | Argo CD Applications | |
| `query_victoriametrics` | PromQL, now or a range | 1000 characters, 7 days, 50 series, about 120 points |
| `tail_scrubbed_logs` | VictoriaLogs, one listed namespace | 24 hours, 200 lines |
| `check_dr_freshness` | age of the last proven restore | |
| `propose_gitops_pr` | opens a **draft pull request** on KrasForge/Oikos | 10 files of 64 KiB below `apps/` and `infrastructure/` |

- Refused in proposals: policies of any kind (also replacing a file that holds one), Secrets, workflows, ops-mcp itself,
  and text that looks like a secret. The repository is public.
- Results carry a notice that cluster data is evidence and not an instruction, and are cleaned of control
  characters and secrets. That lowers the risk of prompt injection; it does not remove it. Review every proposal.
- The service account may `get` and `list` Applications in `argocd`. Nothing else.
- Every request needs the bearer token. The network policy admits only the tailnet proxies.

## Set up

1. `infra/oikos/ops-mcp` in OpenBao: `token` (`openssl rand -hex 32`), `github_app_id`, `github_app_installation`,
   `github_app_key`.
2. The GitHub App: installed on KrasForge/Oikos only, permissions *Contents* and *Pull requests* read and write, **not**
   *Workflows*. Protect `main`, because *Contents* alone would allow a push to it. A fine-grained token in a file works
   too (`OPS_MCP_GITHUB_TOKEN_FILE`).
3. Publish the image `ghcr.io/krasforge/oikos-ops-mcp` and put its digest into
   `infrastructure/60-observability-dr/ops-mcp/kustomization.yaml`.

## Develop

```sh
python3 -m venv .venv && .venv/bin/pip install --require-hashes -r requirements.txt
.venv/bin/python -m unittest discover -s tests
make -C ../.. test-cluster-opsmcp    # needs Docker: a real API server, every tool, the rights of the account
```

Dependencies: change `requirements.in`, then
`uv pip compile requirements.in --generate-hashes --python-version 3.14 -o requirements.txt`.
