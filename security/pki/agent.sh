#!/bin/sh
# Runs step-ca and renews the certificate of every service in /services.txt when a third of its time is
# left. Files change as the kubelet changes them: a new directory, then the link ..data, so a reader never
# sees a certificate with the wrong key (apps/praxis/reload.py waits for that link).
set -eu
umask 077
hours=${CERTIFICATE_HOURS:-72}
rm -f /tmp/ready
step-ca --password-file "$STEPPATH/password" "$STEPPATH/config/ca.json" &
ca=$!
trap 'kill $ca; exit 0' TERM INT

publish() { # directory, uid, directory with the new files
  new="..$(date +%s)-$$"
  mv "$3" "$1/$new"
  chown -R "$2:$2" "$1/$new"; chmod 550 "$1/$new"; chmod 440 "$1/$new"/*
  old=$(readlink "$1/..data" || true)
  ln -s "$new" "$1/..new"; mv -T "$1/..new" "$1/..data"
  for file in "$1/$new"/*; do ln -sfn "..data/${file##*/}" "$1/${file##*/}"; done
  if [ -n "$old" ]; then rm -rf "${1:?}/$old"; fi
}

issue() { # name, uid, dns names
  name=$1 uid=$2; shift 2
  dir=/tls/$name next=/tls/$name/.next
  mkdir -p "$dir"
  step certificate needs-renewal "$dir/tls.crt" --expires-in 33% >/dev/null 2>&1 || [ ! -e "$dir/tls.crt" ] || return 0
  rm -rf "$next"; mkdir "$next"
  sans=''
  for san; do sans="$sans --san $san"; done
  # shellcheck disable=SC2086 # one argument each
  step ca certificate "$1" "$next/tls.crt" "$next/tls.key" $sans --not-after "${hours}h" --provisioner oikos \
    --provisioner-password-file "$STEPPATH/password" --ca-url https://localhost:9000 --root "$STEPPATH/certs/root_ca.crt" --force >/tmp/log 2>&1 || { cat /tmp/log >&2; return 1; }
  # Modulo reads PKCS#8 only, and the others read it too.
  step crypto key format --pkcs8 --pem --no-password --insecure --out "$next/pkcs8" "$next/tls.key" >/tmp/log 2>&1 || { cat /tmp/log >&2; return 1; }
  mv "$next/pkcs8" "$next/tls.key"
  cp "$STEPPATH/certs/root_ca.crt" "$next/ca.pem"
  publish "$dir" "$uid" "$next"
  chmod 755 "$dir"
  echo "issued $name"
}

until step ca health --ca-url https://localhost:9000 --root "$STEPPATH/certs/root_ca.crt" >/dev/null 2>&1; do
  kill -0 "$ca"; sleep 0.2
done
mkdir -p /tls/ca && chmod 755 /tls /tls/ca
if ! cmp -s "$STEPPATH/certs/root_ca.crt" /tls/ca/oikos-internal-ca.pem; then
  rm -rf /tls/ca/.next; mkdir /tls/ca/.next
  cp "$STEPPATH/certs/root_ca.crt" /tls/ca/.next/oikos-internal-ca.pem
  publish /tls/ca 0 /tls/ca/.next
  chmod 755 /tls/ca/..data/ && chmod 444 /tls/ca/..data/*
fi
while kill -0 "$ca"; do
  while read -r name uid names; do
    case $name in ''|'#'*) continue ;; esac
    # shellcheck disable=SC2086 # one argument each
    issue "$name" "$uid" $names
  done < /services.txt
  touch /tmp/ready
  sleep 60 & wait $!
done
exit 1
