"""Sends SIGHUP to the Praxis host when its mounted files change.

Praxis reloads tokens, certificates and trusted CAs on SIGHUP only (docs/host.md), and the kubelet
replaces mounted files without telling anyone. Runs as a second container that shares the process
namespace. The host validates everything before it applies anything, so a bad file changes nothing.
"""
import os
import signal
import time

DIRECTORIES = ("/etc/praxis/tls", "/etc/praxis/ca", "/etc/praxis/config")


def versions():
    # The kubelet swaps the ..data link once all files of a volume are written.
    return [os.path.realpath(os.path.join(d, "..data")) for d in DIRECTORIES]


def host_pid():
    for entry in filter(str.isdigit, os.listdir("/proc")):
        try:
            with open(f"/proc/{entry}/cmdline", "rb") as cmdline:
                if b"\0praxis.host\0serve\0" in cmdline.read():
                    return int(entry)
        except OSError:
            continue
    return None


seen = versions()
while True:
    time.sleep(5)
    now = versions()
    pid = host_pid() if now != seen else None
    if pid is not None:
        os.kill(pid, signal.SIGHUP)
        print("files changed: reload requested", flush=True)
        seen = now
