# Finance alerts

A daily job on the Modulo host. It runs the rules of **Money → Review**
(`frontend/src/features/workspace/financeAlerts.ts`) on the stored finance
record and sends alerts that were not sent before to ntfy.

- The pushed text has names and dates but no amounts. The topic has no login.
- The check runs in a container without network, writable disk or privileges.
- An encrypted finance record cannot be read here. Alerts then only show in Modulo.
- Sent alert ids are kept in `/var/lib/finance-alerts/sent`.

## Install or update

Set `NTFY_URL`, `MODULO_SERVICE_USER` (the rootless Docker user) and, if it is not
`modulo-db-1`, `MODULO_DB_CONTAINER` in `/etc/default/finance-alerts` (mode 600).

```sh
npx esbuild frontend/scripts/financeAlerts.ts --bundle --platform=node --format=cjs --outfile=check.cjs
install -D -m 644 check.cjs /usr/local/lib/finance-alerts/check.cjs
install -m 755 deploy/finance-alerts/finance-alerts /usr/local/sbin/
install -m 644 deploy/finance-alerts/finance-alerts.{service,timer} /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now finance-alerts.timer
```

Rebuild `check.cjs` whenever the alert rules or the finance model change.
