# SPDX-License-Identifier: MIT
"""Observe a desktop user's chosen application without logging its command or paths."""

import os
import re
import time

from . import gates, sysfs
from .probe import timed


def _process(pid):
    base = "/proc/%d" % pid
    stat = (sysfs.read(base + "/stat") or "").rpartition(") ")[2].split()
    if len(stat) < 20 or stat[0] in ("Z", "X"):
        return None
    # Fields 14/15 and 22, after removing pid and the parenthesized comm.
    return int(stat[19]), int(stat[11]) + int(stat[12])


def _evidence(pid):
    if os.stat(sysfs.root("/proc/%d" % pid)).st_uid != os.geteuid():
        return {}
    start = _process(pid)
    if not start:
        return {}
    maps = (sysfs.read("/proc/%d/maps" % pid, limit=8 * 1024 * 1024) or "").lower()
    evidence = {
        "browser": bool(re.search(r"/(libxul\.so|chrome|chromium|firefox)(?:\s|$)", maps)),
        "steam": bool(re.search(r"/(steam|steamwebhelper|steamclient\.so)(?:\s|$)", maps)),
        "wine": "/ntdll.dll" in maps or "/ntdll.so" in maps,
        "proton": bool(re.search(r"/(?:proton[^/]*|[^/]+-proton[^/]*)/", maps)),
        "graphics": any(x in maps for x in ("/d3d12.dll", "/d3d11.dll", "/d3d9.dll", "/vulkan-1.dll")),
        "vulkan": "libvulkan" in maps or "winevulkan" in maps,
        "translation": any(x in maps for x in ("libfex", "/fexloader", "/fexinterpreter", "/box64")),
    }
    time.sleep(1)
    end = _process(pid)
    if not end or start[0] != end[0]:
        return {}
    evidence["cpu_ticks"] = end[1] - start[1]
    return evidence


def gate_session(machine, kind, pid, redactor=None):
    t0 = time.monotonic()
    flags = set()
    for line in (sysfs.read("/proc/cpuinfo") or "").splitlines():
        if line.partition(":")[0].strip() == "Features":
            flags.update(line.partition(":")[2].split())
    details = {"kind": kind, "sme": "sme" in flags, "sve": "sve" in flags, "features_known": bool(flags)}
    checks = []
    if os.geteuid() == 0 or pid < 1:
        checks.append(gates._row("session.process", "fail", "run as desktop user with a positive PID"))
    else:
        state, error = timed(_evidence, 5, pid)
        if error or not state:
            checks.append(gates._row("session.process", "fail", "process absent, changed or inaccessible"))
        else:
            details["observed"] = state
            required = ("wine", "proton", "graphics", "vulkan") if kind == "proton" else (kind,)
            for key in required:
                checks.append(gates._row("session." + key, "pass" if state[key] else "fail",
                                         "mapped" if state[key] else "mapping not observed"))
            checks.append(gates._row("session.activity", "pass" if state["cpu_ticks"] > 0 else "warn",
                                     "%d CPU ticks in 1s" % state["cpu_ticks"]))
    return gates._finalize("session", machine, checks, details, time.monotonic() - t0, redactor=redactor)
