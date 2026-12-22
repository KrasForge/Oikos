"""Opens a draft pull request on one repository. This is the only thing the server writes, and it
writes to GitHub: Argo CD applies it after a person has merged it."""

import re
import secrets
import time
from pathlib import Path
from urllib.parse import quote

import httpx2
import jwt

from .guard import Refused, check_content, check_path, check_public

MAX_FILES = 10
MAX_BYTES = 64 * 1024


async def _token(settings, client):
    """A token from a file, or a one-hour token of a GitHub App, limited to this repository."""
    if settings.github_token_file:
        return Path(settings.github_token_file).read_text().strip()
    if not settings.github_app_id:
        raise Refused("no GitHub credential is configured, so nothing can be proposed")
    now = int(time.time())
    claims = {"iat": now - 60, "exp": now + 300, "iss": settings.github_app_id}
    assertion = jwt.encode(claims, Path(settings.github_app_key_file).read_text(), algorithm="RS256")
    answer = await client.post(f"/app/installations/{settings.github_app_installation}/access_tokens",
                               headers={"Authorization": f"Bearer {assertion}"},
                               json={"repositories": [settings.repository.split("/")[1]],
                                     "permissions": {"contents": "write", "pull_requests": "write"}})
    answer.raise_for_status()
    return answer.json()["token"]


def check(title, reason, files):
    if not 1 <= len(files) <= MAX_FILES:
        raise Refused(f"between 1 and {MAX_FILES} files")
    if len({file.path for file in files}) != len(files):
        raise Refused("the same path twice")
    check_public(f"{title}\n{reason}")
    for file in files:
        check_path(file.path)
        if len(file.content.encode()) > MAX_BYTES:
            raise Refused(f"{file.path!r} is larger than {MAX_BYTES} bytes")
        check_content(file.path, file.content)
        check_public(file.content)


async def propose(settings, title, reason, files):
    check(title, reason, files)
    async with httpx2.AsyncClient(base_url=settings.github, timeout=30, headers={"Accept": "application/vnd.github+json"}) as client:
        client.headers["Authorization"] = f"Bearer {await _token(settings, client)}"

        async def call(method, path, body=None, missing_ok=False):
            answer = await client.request(method, f"/repos/{settings.repository}{path}", json=body)
            if missing_ok and answer.status_code == 404:
                return None
            answer.raise_for_status()
            return answer

        base = (await call("GET", f"/git/ref/heads/{settings.base_branch}")).json()["object"]["sha"]
        for file in files:
            # What is there now counts too: a policy must not be replaced by something harmless.
            now = await call("GET", f"/contents/{quote(file.path)}?ref={base}", missing_ok=True)
            if now is None:
                continue
            if not isinstance(now.json(), dict) or now.json().get("type") != "file":
                raise Refused(f"{file.path!r} is not a regular file")
            raw = await client.get(f"/repos/{settings.repository}/contents/{quote(file.path)}?ref={base}",
                                   headers={"Accept": "application/vnd.github.raw+json"})
            raw.raise_for_status()
            check_content(file.path, raw.text)

        tree = (await call("POST", "/git/trees", {"base_tree": base, "tree": [
            {"path": file.path, "mode": "100644", "type": "blob", "content": file.content} for file in files]})).json()["sha"]
        commit = (await call("POST", "/git/commits", {"message": title, "tree": tree, "parents": [base]})).json()["sha"]
        slug = re.sub(r"[^a-z0-9]+", "-", title.lower()).strip("-")[:40] or "change"
        branch = f"ops-mcp/{slug}-{secrets.token_hex(4)}"
        await call("POST", "/git/refs", {"ref": f"refs/heads/{branch}", "sha": commit})
        # No mentions: a proposal must not notify whoever a log line names.
        body = f"Proposed by an agent through ops-mcp. Review it like code from a stranger.\n\n{reason}".replace("@", "@\u200b")
        pull = (await call("POST", "/pulls", {"title": title, "body": body, "head": branch, "base": settings.base_branch,
                                              "draft": True})).json()
    return {"url": pull["html_url"], "branch": branch, "applied": False}
