# SPDX-License-Identifier: MIT
"""Read-only post-boot and resume checks. Power transitions belong to the caller."""

from collections import Counter
import hashlib
import json
import math
import os
import re
import shutil
import stat
import time

from . import display, gates, sysfs
from .probe import timed


def output_spec(value):
    if not re.fullmatch(r"(dcp|nvidia):(DP|HDMI|eDP):[1-9]\d*x[1-9]\d*@[1-9]\d*", value):
        raise ValueError("expected e.g. dcp:DP:3840x2160@120")
    return value


def _outputs():
    kms = gates._kms_connectors()
    outputs = []
    for c in display.connectors():
        card, port = c["name"].split("-", 1)
        kind = port.split("-", 1)[0]
        if c["status"] != "connected" or kind not in ("HDMI", "DP", "eDP"):
            continue
        driver = sysfs.basename_of_link("/sys/class/drm/%s/device/driver" % card)
        owner = {"apple-drm": "dcp", "appledrm": "dcp", "nvidia": "nvidia"}.get(driver, "other")
        conn = kms.get(c["name"], {})
        crtc = conn.get("crtc") or {}
        active = (crtc.get("props") or {}).get("ACTIVE", {}).get("value")
        info = gates._kms_props_summary(conn)
        mode = info.get("active_mode") or {}
        hz = mode.get("refresh_Hz") or 0
        enabled = (c["enabled"] == "enabled" and c["dpms"] != "Off" and active != 0
                   and info.get("link_status") not in ("Bad", 1) and hz > 0)
        spec = "%s:%s:%dx%d@%d" % (owner, kind, mode.get("w", 0), mode.get("h", 0), round(hz))
        outputs.append({"connector": c["name"], "spec": spec, "active": enabled,
                        "refresh_Hz": hz, "crtc": crtc.get("id")})
    return outputs


def _usb():
    devices = {}
    for node in sysfs.listdir("/sys/bus/usb/devices"):
        if not re.fullmatch(r"\d+-\d+(?:\.\d+)*", node):
            continue
        path = "/sys/bus/usb/devices/" + node
        pair = [sysfs.read(path + "/" + key) for key in ("idVendor", "idProduct")]
        if all(pair) and sysfs.read(path + "/authorized") == "1":
            devices[node] = {"product": ":".join(pair), "address": sysfs.read_int(path + "/devnum")}
    return devices


def _input():
    names = [(sysfs.read("/sys/class/input/%s/device/name" % n) or "").lower()
             for n in sysfs.listdir("/sys/class/input") if re.fullmatch(r"event\d+", n)]
    mtp = [name for name in names if name.startswith("apple mtp ")]
    return {"keyboard": any("keyboard" in n for n in mtp),
            "trackpad": any("multi-touch" in n or "trackpad" in n for n in mtp)}


def _radios():
    wifi = []
    for n in sysfs.listdir("/sys/class/net"):
        base = "/sys/class/net/" + n
        if sysfs.exists(base + "/phy80211") or sysfs.isdir(base + "/wireless"):
            wifi.append(sysfs.read(base + "/operstate") == "up" and sysfs.read(base + "/carrier") == "1")
    hci = any(re.fullmatch(r"hci\d+", n) for n in sysfs.listdir("/sys/class/bluetooth"))
    powered = None
    if hci and shutil.which("bluetoothctl"):
        rc, out, _, _ = gates._run_cmd(["bluetoothctl", "show"], 3)
        if rc == 0:
            powered = bool(re.search(r"^\s*Powered:\s+yes\s*$", out, re.M))
    return {"wifi": bool(wifi), "linked": any(wifi), "hci": hci, "powered": powered}


def _power():
    bindings = set()
    for node in sysfs.listdir("/sys/bus/platform/devices"):
        path = "/sys/bus/platform/devices/" + node
        driver = sysfs.basename_of_link(path + "/driver")
        if driver in ("apple-pmp", "apple_pmp", "apple-clpc", "apple_clpc"):
            bindings.add(driver[6:])
    temps = []
    for dev in sysfs.listdir("/sys/class/hwmon"):
        path = "/sys/class/hwmon/" + dev
        for attr in sysfs.listdir(path):
            if re.fullmatch(r"temp\d+_input", attr):
                v = sysfs.read_int(path + "/" + attr)
                if v is not None and 0 < v < 150000:
                    temps.append(v / 1000)
    return {"bound": sorted(bindings), "sensors": len(temps), "peak_C": max(temps, default=None)}


def _sleep():
    boot = sysfs.read("/proc/sys/kernel/random/boot_id")
    base = "/sys/power/suspend_stats/"
    return {"boot": hashlib.sha256(boot.encode()).hexdigest()[:24] if boot else None,
            "success": sysfs.read_int(base + "success"), "fail": sysfs.read_int(base + "fail"),
            "suspended_s": round(time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic(), 3),
            "monotonic_s": time.monotonic()}


def _kernel():
    rc, text, _, _ = gates._run_cmd(["dmesg", "--time-format=raw"], 4)
    if rc != 0:
        text = ""
    pattern = r"^\[\s*([\d.]+)\].*apple-drm .*bound \S+\.dcp\b"
    bound = re.findall(pattern, text, re.M)
    if not bound and shutil.which("journalctl"):
        rc, log, _, _ = gates._run_cmd(["journalctl", "-k", "-b", "0", "--no-pager",
                                        "-o", "short-monotonic", "-g", r"apple-drm .*bound .*\.dcp"], 3)
        if rc == 0:
            bound = re.findall(pattern, log, re.M)
    entries = re.findall(r"^\[\s*([\d.]+)\]\s+PM: suspend entry \((\w+)\)", text, re.M)
    exits = re.findall(r"^\[\s*([\d.]+)\]\s+PM: suspend exit\b", text, re.M)
    return {"first_dcp_s": float(bound[0]) if bound else None,
            "mode": entries[-1][1] if entries else None,
            "entry_s": float(entries[-1][0]) if entries else None,
            "exit_s": float(exits[-1]) if exits else None}


class Mismatch(ValueError):
    """Fixed diagnostic suitable for inclusion in the public output."""


def _compare(path, mode, now, reconnect=None):
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
    with os.fdopen(fd, encoding="utf-8") as f:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > 1024 * 1024:
            raise Mismatch("expected a regular platform JSON file up to 1 MiB")
        doc = json.loads(f.read(1024 * 1024 + 1))
    if doc.get("gate") == "shipping":
        doc = doc["gates"]["platform"]
    if (doc["schema"], doc["version"], doc["gate"], doc["exit"]) != (gates.SCHEMA, 1, "platform", 0):
        raise Mismatch("need a passing baseline platform report")
    old = doc["details"]
    a, b = old["sleep"], now["sleep"]
    k = now["kernel"]
    if not a["boot"] or a["boot"] != b["boot"]:
        raise Mismatch("boot changed or unknown")

    def products(devices):
        return sorted(d["product"] for d in devices.values())

    if products(old["usb"]) != products(now["usb"]):
        raise Mismatch("USB inventory changed")
    if sorted(o["spec"] for o in old["outputs"]) != sorted(o["spec"] for o in now["outputs"]):
        raise Mismatch("display routes or modes changed")
    if old["power"]["bound"] != now["power"]["bound"] or old["input"] != now["input"]:
        raise Mismatch("power drivers or MTP endpoints changed")
    if reconnect is not None:
        prev = old["usb"].get(reconnect, {})
        cur = now["usb"].get(reconnect, {})
        if (prev.get("product") != cur.get("product") or not prev.get("address")
                or not cur.get("address") or prev["address"] == cur["address"]
                or a["monotonic_s"] >= b["monotonic_s"]):
            raise Mismatch("expected the same product at that port with a new USB address")
        return "USB device enumerated again on the same port"

    if b["success"] != a["success"] + 1 or b["fail"] != a["fail"] or a["fail"] is None:
        raise Mismatch("expected one additional successful suspend and no failures")
    if not (k["mode"] == mode and a["monotonic_s"] <= k["entry_s"] < k["exit_s"] <= b["monotonic_s"]):
        raise Mismatch("missing fresh kernel entry/exit for " + mode)
    duration = b["suspended_s"] - a["suspended_s"]
    if not math.isfinite(duration) or duration < 1:
        raise Mismatch("less than one second suspended")
    return "%s, %.2fs suspended, same boot and inventory" % (mode, duration)


def gate_platform(machine, outputs=(), require_mtp=False, require_clpc=False,
                  before=None, mode="deep", redactor=None, reconnect=None):
    t0 = time.monotonic()
    rows, details = [], {}

    def check(name, ok, reason, missing="fail"):
        rows.append(gates._row(name, "pass" if ok else missing, reason))

    for name, fn in (("sleep", _sleep), ("kernel", _kernel), ("outputs", _outputs),
                     ("input", _input), ("usb", _usb), ("radios", _radios), ("power", _power)):
        value, error = timed(fn, 9)
        if error:
            check(name, False, error)
        else:
            details[name] = value

    if "sleep" in details:
        sleep = details["sleep"]
        check("boot.identity", bool(sleep["boot"]), "boot fingerprint available" if sleep["boot"] else "no boot ID")
    if "outputs" in details:
        active = [o for o in details["outputs"] if o["active"]]
        # Cloning the same CRTC onto two connectors cannot satisfy two independent outputs.
        pipes = {(o["connector"].split("-")[0], o["crtc"]) for o in active if o["crtc"]}
        specs = Counter(o["spec"] for o in active)
        check("display.active", bool(active) and len(pipes) == len(details["outputs"]),
              "%d independent active pipes for %d connected outputs" % (len(pipes), len(details["outputs"])))
        check("display.dcp", any(s.startswith("dcp:") for s in specs), ", ".join(specs.elements()) or "no active output")
        for spec, count in Counter(outputs).items():
            check("display.required", specs[spec] >= count, "%s active %d, required %d" % (spec, specs[spec], count))
    if "kernel" in details:
        first = details["kernel"].get("first_dcp_s")
        check("display.bind", first is not None, "first DCP bind %s s" % first if first is not None
              else "boot log unavailable or no DCP bind", "warn")
    if "input" in details and (require_mtp or "MacBook" in machine.model):
        for name, present in details["input"].items():
            check("mtp." + name, present, "event endpoint present" if present else "missing built-in endpoint")
    if "radios" in details:
        r = details["radios"]
        check("wifi.link", r["linked"], "Wi-Fi linked" if r["linked"] else "no Wi-Fi link",
              "warn" if r["wifi"] else "fail")
        check("bluetooth.power", r["powered"], "HCI powered" if r["powered"] else "no confirmed powered HCI",
              "warn" if r["hci"] else "fail")
    if "power" in details:
        p = details["power"]
        check("thermal.readings", p["sensors"], "%d hwmon channels, peak %s C" % (p["sensors"], p["peak_C"]))
        for name in (("pmp", "clpc") if require_clpc else ("pmp",)):
            check(name, name in p["bound"], "bound" if name in p["bound"] else "no bound platform device")
    if "usb" in details:
        check("usb.inventory", sysfs.isdir("/sys/bus/usb/devices"), "%d authorized devices" % len(details["usb"]))
    if before is not None:
        name = "usb.reconnect" if reconnect is not None else "resume"
        try:
            result = _compare(before, mode, details, reconnect)
        except Mismatch as error:
            check(name, False, str(error))
        except (OSError, KeyError, TypeError, ValueError, AttributeError, OverflowError, RecursionError):
            check(name, False, "invalid baseline or transition evidence")
        else:
            check(name, True, result)
    return gates._finalize("platform", machine, rows, details, time.monotonic() - t0, redactor=redactor)
