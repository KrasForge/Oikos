#!/usr/bin/env bash
# No plaintext Secret object in Git. Gitleaks finds credentials by their shape; this finds the
# rest: a Secret may hold only values encrypted by SOPS, or REPLACE-ME in an example.
# Checks the files given as arguments, or every tracked YAML file.
set -Eeuo pipefail
cd "$(git rev-parse --show-toplevel)"
if (($#)); then files=("$@"); else
  files=()
  while IFS= read -r file; do files+=("$file"); done < <(git ls-files -- '*.yaml' '*.yml')
fi
fail=0
for file in "${files[@]}"; do
  case $file in legacy/*) continue ;; esac # old files nobody deploys; Gitleaks still scans them
  allowed='^ENC\[AES256_GCM,'
  if [[ $file == *.sops.yaml && $file != .sops.yaml ]]; then
    yq -e 'has("sops")' "$file" >/dev/null 2>&1 || { echo "$file: not encrypted by sops" >&2; fail=1; }
  else
    grep -qE '^kind: Secret$' "$file" || continue
    allowed='^REPLACE-ME$'
  fi
  # shellcheck disable=SC2016 # $s belongs to yq
  while IFS= read -r key; do
    echo "$file: $key is not encrypted" >&2; fail=1
  done < <(allowed=$allowed yq -N 'select(.kind == "Secret") | . as $s | ((.data // {}) * (.stringData // {})) | to_entries[]
    | select(.value | tostring | test(strenv(allowed)) | not) | $s.metadata.name + "/" + .key' "$file")
done
exit "$fail"
