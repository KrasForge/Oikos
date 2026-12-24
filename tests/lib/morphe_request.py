"""Prints Praxis' question about the fabrication files in a directory: morphe_request.py DIRECTORY"""
import base64
import hashlib
import json
import sys
from pathlib import Path

root = Path(sys.argv[1])
files = [(p.relative_to(root).as_posix(), p.read_bytes()) for p in sorted(root.rglob("*")) if p.is_file()]
print(json.dumps({
    "schema": "praxis.validation-request", "schema_version": 1, "process_id": "p", "attempt_id": "a", "snapshot_id": "s",
    "check": {"check_id": "fabrication", "parameters": {}},
    "files": [{"path": path, "sha256": hashlib.sha256(data).hexdigest(), "content_base64": base64.b64encode(data).decode()}
              for path, data in files]}))
