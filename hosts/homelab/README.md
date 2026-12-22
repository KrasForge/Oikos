# Homelab monitors and backup captures

Systemd user timers for the home network: router, access points, Raspberry Pi, Matrix and
Paperless backups, and their restore drills. Private addresses and paths come from
`~/.config/modulo/homelab.env` (template: `homelab.env.example`), never from this repository.

The units expect this checkout at `~/Oikos`. Units installed earlier still point to
`~/scripts` or `~/ChatGPT/Modulo/scripts` and keep working from those copies until reinstalled:

```sh
cp hosts/homelab/NAME.{service,timer} ~/.config/systemd/user/
systemctl --user daemon-reload && systemctl --user enable --now NAME.timer
```
