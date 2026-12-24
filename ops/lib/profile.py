"""Profiles: their memory budget, and which one fits this machine."""
import os
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
NAMES = ("nano", "compact", "expanded", "cluster")
CLASSES = ("OIKOS_RESIDENT", "OIKOS_LIGHT", "OIKOS_HEAVY", "OIKOS_RESERVED")
SHARE = 0.85  # of the machine, at most


class Refused(Exception):
    def __init__(self, message, status=1):
        super().__init__(message)
        self.status = status


def path(name):
    return ROOT / "profiles" / f".env.{name}"


def parse(text):
    values = {}
    for number, line in enumerate(text.splitlines(), 1):
        if not line.strip() or line.startswith("#"):
            continue
        match = re.fullmatch(r"([A-Z][A-Z0-9_]*)=(.*)", line)
        if not match or match[1] in values:
            raise Refused(f"line {number}: expected a NAME=value that is not there yet: {line}")
        values[match[1]] = match[2]
    return values


def load(name):
    return parse(path(name).read_text())


def megabytes(text):
    number, unit = re.fullmatch(r"(\d+)\s*([mMgG])[bB]?", text).groups()
    return int(number) * (1024 if unit in "gG" else 1)


def budget(values):
    """The most that can be in use at once, and what is wrong with the profile."""
    units = {kind: values[kind].split() for kind in CLASSES}
    problems = []
    known = [unit for names in units.values() for unit in names]
    for unit in sorted({u for u in known if known.count(u) > 1}):
        problems.append(f"{unit} is in more than one class")
    size = {}
    for unit in known:
        size[unit] = int(values.get(f"{unit}_MEM_MB", 0))
        if size[unit] <= 0:
            problems.append(f"{unit} has no memory limit")
    slots, idle = int(values["OIKOS_HEAVY_SLOTS"]), int(values["OIKOS_WARM_IDLE_MB"])
    if slots < 1:
        problems.append("OIKOS_HEAVY_SLOTS has to be at least 1")
    heavy = sorted((size[u] for u in units["OIKOS_HEAVY"]), reverse=True)
    parts = {
        "resident": sum(size[u] for u in units["OIKOS_RESIDENT"]),
        "reserved": sum(size[u] for u in units["OIKOS_RESERVED"]),
        "light": sum(size[u] for u in units["OIKOS_LIGHT"]),
        "heavy": sum(heavy[:slots]),
        "idle": idle * len(heavy[slots:]),
    }
    host = int(values["OIKOS_HOST_RAM_MB"])
    peak, limit = sum(parts.values()), min(int(host * SHARE), host - int(values["OIKOS_KERNEL_RESERVE_MB"]))
    # The cluster has quotas instead: its engines are on several machines.
    if values["OIKOS_PROFILE"] != "cluster" and peak > limit:
        problems.append(f"{peak} MB at the peak, but only {limit} MB of {host} MB may be used")
    # What a process may take has to fit into its container, with room for what is not in that number.
    for inner, unit, share in (("MODULO_JVM_XMX", "MODULO_BACKEND", 0.75), ("METRON_DUCKDB_MEM_LIMIT", "METRON", 0.85),
                               ("PG_SHARED_BUFFERS", "POSTGRES", 0.5)):
        if megabytes(values[inner]) > size.get(unit, 0) * share:
            problems.append(f"{inner}={values[inner]} is more than {share:.0%} of {unit}_MEM_MB")
    return {"parts": parts, "peak": peak, "limit": limit, "host": host, "problems": problems}


def lint():
    """All profiles: the same names everywhere, and every budget holds."""
    problems, names = [], {}
    for name in NAMES:
        values = load(name)
        names[name] = set(values)
        if values["OIKOS_PROFILE"] != name:
            problems.append(f"{name}: OIKOS_PROFILE is {values['OIKOS_PROFILE']}")
        problems += [f"{name}: {p}" for p in budget(values)["problems"]]
    for name in NAMES:
        for missing in sorted(set().union(*names.values()) - names[name]):
            problems.append(f"{name}: {missing} is missing")
    return problems


def machine():
    memory = 0
    try:
        with open("/proc/meminfo") as handle:
            memory = int(re.search(r"MemTotal:\s+(\d+)", handle.read())[1]) // 1024
    except OSError:
        pass
    return {"ram_mb": memory, "cpus": os.cpu_count() or 1, "kvm": os.access("/dev/kvm", os.R_OK | os.W_OK),
            "gpu": any(pathlib.Path("/dev/dri").glob("renderD*"))}


def recommend(found):
    """The largest single-machine profile that fits. Firmware keeps some RAM, hence the 5%."""
    for name in ("expanded", "compact", "nano"):
        values = load(name)
        if found["ram_mb"] >= int(values["OIKOS_HOST_RAM_MB"]) * 0.95 and found["cpus"] >= int(values["OIKOS_HOST_CPUS"]):
            return name
    return None


def choose(args):
    if args.profile:
        return args.profile
    name = recommend(machine())
    if not name:
        raise Refused("no profile fits this machine; `oikosctl profile-check` says why. Force one with --profile")
    return name


def check(args):
    problems = lint()
    if args.lint:
        for name in NAMES[:3]:
            result = budget(load(name))
            print(f"{name:9}" + " ".join(f"{k} {v}" for k, v in result["parts"].items())
                  + f" = {result['peak']} of {result['limit']} MB")
    else:
        found = machine()
        name = recommend(found)
        print(f"this machine: {found['ram_mb']} MB, {found['cpus']} CPUs, KVM {'yes' if found['kvm'] else 'no'}, "
              f"GPU {'yes' if found['gpu'] else 'no'}")
        print(f"profile: {name or 'none fits: nano needs 8 GB and 2 CPUs'}")
        if name:
            values = load(name)
            if values["BASANOS_KVM_ENABLED"] == "true" and not found["kvm"]:
                print("note: no /dev/kvm for this user, so Laplace cannot run")
            if values["CHORA_GL_BACKEND"] == "egl_dri" and not found["gpu"]:
                print("note: no /dev/dri render node, so Chora draws in software")
        if name is None:
            problems.append("this machine is smaller than every profile")
        elif args.profile and NAMES.index(args.profile) > NAMES.index(name):
            problems.append(f"{args.profile} needs more than this machine has")
    for problem in problems:
        print(f"FAIL {problem}")
    return 1 if problems else 0


def register(commands):
    parser = commands.add_parser("profile-check", help="which profile fits, and whether the budgets hold")
    parser.add_argument("--lint", action="store_true", help="only the profile files, not this machine")
    parser.set_defaults(run=check)
