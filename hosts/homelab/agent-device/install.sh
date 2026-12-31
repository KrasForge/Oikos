#!/bin/sh
# Lets the agents of the server use this device, within what oikos-agent-device allows. Debian; again to change it.
#   sudo sh install.sh ADDRESS_OF_THE_SERVER "ssh-ed25519 KEY" [CONTAINER_WITH_OPEN_LOGS ...]
#   sudo sh install.sh --remove
set -eu
user=oikos-agent home=/var/lib/oikos-agent tool=/usr/local/sbin/oikos-agent-device
[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
if [ "${1:-}" = --remove ]; then
  rm -f /etc/sudoers.d/oikos-agent "$home/.ssh/authorized_keys" "$tool" /etc/oikos-agent-device.json
  if id "$user" >/dev/null 2>&1; then userdel "$user"; fi
  rm -rf "$home" /var/lib/oikos-agent-device
  echo "Removed. Agents have no access to this device any more."
  exit 0
fi
[ $# -ge 2 ] || { sed -n 2,4p "$0" >&2; exit 1; }
server=$1 key=$2; shift 2
echo "$server" | grep -Eqx '[0-9a-fA-F.:]+' || { echo "Not an address: $server" >&2; exit 1; }
echo "$key" | grep -Eqx 'ssh-ed25519 [A-Za-z0-9+/=]+' || { echo "Not an ed25519 key." >&2; exit 1; }
for name in "$@"; do echo "$name" | grep -Eqx '[A-Za-z0-9][A-Za-z0-9_.-]*' || { echo "Not a container: $name" >&2; exit 1; }; done
for need in python3 sudo systemd-run visudo; do command -v "$need" >/dev/null || { echo "$need is missing." >&2; exit 1; }; done

install -o root -g root -m 0755 "$(dirname "$0")/oikos-agent-device" "$tool"
printf '%s\n' "$@" | python3 -c 'import json, sys; print(json.dumps({"logs": sys.stdin.read().split(), "never_restart": []}))' > /etc/oikos-agent-device.json.new
if [ -e /etc/oikos-agent-device.json ]; then   # what the owner excluded by hand stays
  python3 - <<'P'
import json
old, new = (json.load(open(f"/etc/oikos-agent-device.json{end}")) for end in ("", ".new"))
json.dump(new | {"never_restart": old.get("never_restart", [])}, open("/etc/oikos-agent-device.json.new", "w"))
P
fi
chmod 0644 /etc/oikos-agent-device.json.new && mv /etc/oikos-agent-device.json.new /etc/oikos-agent-device.json

# No password, no other group. Its files belong to root, so it cannot give itself another key.
id "$user" >/dev/null 2>&1 || useradd --system --user-group --home-dir "$home" --no-create-home --shell /bin/sh --password '*' "$user"
install -d -o root -g root -m 0755 "$home" "$home/.ssh"
rule=$(mktemp)
echo "$user ALL=(root) NOPASSWD: $tool \"\"" > "$rule"
visudo -cqf "$rule" && install -o root -g root -m 0440 "$rule" /etc/sudoers.d/oikos-agent; rm -f "$rule"
[ -e /etc/sudoers.d/oikos-agent ] || { echo "The rule for sudo was refused." >&2; exit 1; }
# The key works from the server only, and only for that one program: no shell, no forwarding.
printf 'restrict,from="%s",command="sudo -n %s" %s\n' "$server" "$tool" "$key" > "$home/.ssh/authorized_keys"
chmod 0644 "$home/.ssh/authorized_keys"
echo "Done. Open logs: ${*:-none}. To undo: sudo sh $0 --remove"
