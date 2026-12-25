"""Heavy slots: at most OIKOS_HEAVY_SLOTS heavy tasks at a time, over all processes on this machine.

A slot is an exclusive flock on RUN/locks/heavy_solver.flock (slot 0) or heavy_solver.flock.N. The kernel
frees it when its holder dies, however that happens. The container may outlive the holder, so whoever
takes a slot first removes what still runs under its label.
"""
import errno
import fcntl
import json
import os
import re
import signal
import socket
import subprocess
import time
import uuid

from . import compose
from .profile import Refused, choose, load

BUSY = 75  # EX_TEMPFAIL: try again


def unit(service):
    return service.replace("-", "_").upper()


def files(directory, slots):
    return [directory / ("heavy_solver.flock" + (f".{n}" if n else "")) for n in range(slots)]


def acquire(directory, slots, wait=0.0, note=""):
    """(slot, handle) once one is free. Close the handle to give it back."""
    directory.mkdir(parents=True, exist_ok=True)
    end = time.monotonic() + wait
    while True:
        for slot, file in enumerate(files(directory, slots)):
            handle = os.open(file, os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o664)
            try:
                fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as error:
                os.close(handle)
                if error.errno not in (errno.EAGAIN, errno.EACCES):
                    raise
                continue
            os.ftruncate(handle, 0)
            os.write(handle, json.dumps({"pid": os.getpid(), "task": note, "since": int(time.time())}).encode())
            return slot, handle
        if time.monotonic() >= end:
            return None
        time.sleep(0.1)


def holders(directory, slots):
    result = []
    for file in files(directory, slots):
        try:
            handle = os.open(file, os.O_RDWR)
        except FileNotFoundError:
            result.append(None)
            continue
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
            result.append(None)
        except OSError:
            result.append(json.loads(os.read(handle, 4096) or b"{}"))
        finally:
            os.close(handle)
    return result


def label(slot):
    return f"oikos.slot={os.environ.get('OIKOS_COMPOSE_PROJECT', 'oikos')}-{slot}"


def leftovers(slot):
    found = subprocess.run(["docker", "ps", "-aq", "--filter", f"label={label(slot)}"], check=True, capture_output=True, text=True).stdout.split()
    if found:
        subprocess.run(["docker", "rm", "-f", *found], check=True, stdout=subprocess.DEVNULL)


def run(args):
    name = choose(args)
    values = load(name)
    if unit(args.service) not in values["OIKOS_HEAVY"].split():
        where = "a worker on a larger machine has to fetch this from Praxis" if name == "nano" else "it needs no slot"
        raise Refused(f"{args.service} is not a heavy service of the profile {name}: {where}", 69)
    task = args.task[1:] if args.task[:1] == ["--"] else args.task
    got = acquire(compose.paths()[1] / "locks", int(values["OIKOS_HEAVY_SLOTS"]), args.wait, args.service)
    if got is None:
        raise Refused(f"all {values['OIKOS_HEAVY_SLOTS']} heavy slots are taken", BUSY)
    slot, handle = got
    grace = values["PRAXIS_RELEASE_ON_GATE_SEC"]
    try:
        leftovers(slot)
        if values["PRAXIS_EPHEMERAL_SOLVERS"] == "false" and task and not args.cold:
            return compose.call(name, "exec", "-T", args.service, *task, check=False).returncode
        container = f"oikos-heavy-{slot}-{uuid.uuid4().hex[:8]}"
        # Its own session: Ctrl-C reaches this process alone, which then stops the container in time.
        child = subprocess.Popen(
            compose.command(name, "run", "--rm", "-T", "--no-deps", "--use-aliases", "--label", label(slot), "--name", container, args.service, *task),
            env=compose.environment(name), start_new_session=True)

        def release(*_):
            subprocess.run(["docker", "stop", "-t", grace, container], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # SIGTERM is what Praxis sends when a task waits for a person: the memory is free within `grace`.
        for number in (signal.SIGTERM, signal.SIGINT):
            signal.signal(number, release)
        return child.wait()
    finally:
        os.close(handle)


def wol_packet(mac):
    """Build a 102-byte Wake-on-LAN magic packet for a colon- or dash-separated MAC address."""
    clean = re.sub(r"[:-]", "", mac.strip())
    if not re.fullmatch(r"[0-9a-fA-F]{12}", clean):
        raise Refused(f"invalid Wake-on-LAN MAC address: {mac}")
    return b"\xff" * 6 + bytes.fromhex(clean) * 16


def wake_on_lan(mac, broadcast="255.255.255.255", port=9):
    """Send a Wake-on-LAN UDP magic packet to wake a sleeping remote-burst workstation."""
    packet = wol_packet(mac)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (broadcast, int(port)))
    return packet


def wake(args):
    mac = args.mac or os.environ.get("OIKOS_REMOTE_WOL_MAC", "")
    if not mac:
        raise Refused("set --mac or OIKOS_REMOTE_WOL_MAC to wake a remote-burst host")
    broadcast = args.broadcast or os.environ.get("OIKOS_REMOTE_WOL_BROADCAST", "255.255.255.255")
    wake_on_lan(mac, broadcast=broadcast, port=args.port)
    print(f"sent Wake-on-LAN magic packet to {mac} via {broadcast}:{args.port}")


def status(args):
    values = load(choose(args))
    for slot, holder in enumerate(holders(compose.paths()[1] / "locks", int(values["OIKOS_HEAVY_SLOTS"]))):
        print(f"slot {slot}: " + (f"{holder.get('task')} (pid {holder.get('pid')}, {int(time.time()) - holder.get('since', 0)} s)" if holder else "free"))


def register(commands):
    parser = commands.add_parser("heavy", help="run a heavy task when a slot is free, or show the slots")
    inner = parser.add_subparsers(dest="action", required=True)
    one = inner.add_parser("run", help=f"exit status {BUSY}: no slot is free")
    one.add_argument("--wait", type=float, default=0, metavar="SECONDS")
    one.add_argument("--cold", action="store_true", help="a container of its own although the service is up")
    one.add_argument("service")
    one.add_argument("task", nargs="...")
    one.set_defaults(run=run)
    inner.add_parser("status").set_defaults(run=status)
    w = inner.add_parser("wake", help="send a Wake-on-LAN magic packet to the remote-burst workstation")
    w.add_argument("--mac", default="")
    w.add_argument("--broadcast", default="")
    w.add_argument("--port", type=int, default=9)
    w.set_defaults(run=wake)
