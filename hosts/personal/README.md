# Personal infrastructure configuration

Ansible baseline for the owner's own machines. It holds no credentials, keys or
real addresses: `inventory.example.yml` contains placeholders only. Copy it
outside Git and fill in real values there. The operating and recovery runbooks
are private and must not be added to this repository.

```sh
uv sync --project infra/personal --locked
python3 scripts/verify-personal-infra.py
```
