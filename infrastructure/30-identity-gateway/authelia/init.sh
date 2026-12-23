#!/usr/bin/env bash
# Writes the account and the secrets Authelia needs into DIR/users and DIR/secrets.
#
#   init.sh DIR USER EMAIL "FULL NAME" [--platform]
#
# Asks for the password (or reads SIGN_IN_PASSWORD). Existing secrets are kept, so running it again only
# sets the account and its password. --platform adds the secrets of the clients in the cluster and
# the groups for Argo CD and Grafana. Needs Docker and openssl.
set -Eeuo pipefail
umask 077
(($# == 4 || $# == 5)) && [[ ${5:---platform} == --platform ]] || { sed -n '2,8s/^# \{0,1\}//p' "$0" >&2; exit 2; }
dir=$1 user=$2 email=$3 name=$4 platform=${5:+true}
image=${AUTHELIA_IMAGE:-authelia/authelia:4.39.28@sha256:bd97cff4fcbf715b5ff1f9ae286afbe6033afce385302520b0368122d43a6f54}
[[ $user =~ ^[a-z0-9._-]+$ && $email =~ ^[^[:space:]\'\"@]+@[^[:space:]\'\"@]+$ && $name != *[\'\"\\]* ]] || { echo 'User, email or name has characters that are not allowed.' >&2; exit 2; }

digest() { # algorithm, value: the digest, with the value kept out of this host's process list
  local out
  # shellcheck disable=SC2016 # expands in the container
  out=$(VALUE=$2 docker run --rm -e VALUE --entrypoint sh "$image" -c 'authelia crypto hash generate "$0" --password "$VALUE"' "$1")
  [[ $out == 'Digest: $'* ]] || { echo 'Authelia returned no digest.' >&2; return 1; }
  printf '%s' "${out#Digest: }"
}
keep() { # name, command: the command's output becomes the secret, unless there is one already
  local file=$dir/secrets/$1; shift
  [[ -s $file ]] && return
  printf '%s' "$("$@")" > "$file.new" # no newline: it would become part of the secret in OpenBao
  mv "$file.new" "$file"
}

password=${SIGN_IN_PASSWORD:-}
if [[ -z $password ]]; then
  read -rsp "Password for $user: " password; echo >&2
  read -rsp 'Again: ' again; echo >&2
  [[ $password == "$again" ]] || { echo 'The passwords differ.' >&2; exit 1; }
fi
((${#password} >= 12)) || { echo 'Use at least 12 characters.' >&2; exit 1; }

mkdir -p "$dir/secrets" "$dir/users"
for secret in session storage hmac; do keep "$secret" openssl rand -hex 32; done
keep jwks openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:3072
groups='admin'
if [[ $platform ]]; then
  groups='admin, platform-admin'
  for client in argocd grafana modulo_load_test; do
    keep "$client" openssl rand -hex 32
    keep "${client}_hash" digest pbkdf2 "$(<"$dir/secrets/$client")"
  done
fi
hash=$(digest argon2 "$password")
cat > "$dir/users/users.yml.new" <<YAML
users:
  $user:
    displayname: '$name'
    password: '$hash'
    email: '$email'
    groups: [$groups]
YAML
mv "$dir/users/users.yml.new" "$dir/users/users.yml"
echo "Wrote $dir/users/users.yml and $dir/secrets."
