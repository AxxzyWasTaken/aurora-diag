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

from . import display, fans, gates, sysfs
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


def _dt_caps():
    base = None
    for candidate in ("/sys/firmware/devicetree/base", "/proc/device-tree"):
        if sysfs.isdir(candidate):
            base = candidate
            break
    caps = {"spi_hid": False, "mtp": False, "pmp": False}
    if not base:
        return caps
    skip_dirs = {"cpus", "reserved-memory", "chosen", "aliases"}

    def walk(path, depth):
        for entry in sysfs.listdir(path):
            if entry in skip_dirs or entry.startswith("opp-table"):
                continue
            full = path + "/" + entry
            if not sysfs.isdir(full):
                continue
            if sysfs.exists(full + "/compatible"):
                st = sysfs.dt_strings(full + "/status")
                if not st or st[0] in ("okay", "ok"):
                    for c in sysfs.dt_strings(full + "/compatible"):
                        if c == "apple,spi-hid-transport" or c.startswith("apple,spi-hid"):
                            caps["spi_hid"] = True
                        elif c in ("apple,mtp", "apple,dockchannel-hid") or re.fullmatch(
                                r"apple,[a-z0-9]+-(?:mtp|dockchannel-hid)", c):
                            caps["mtp"] = True
                        elif re.fullmatch(r"apple,(?:[a-z0-9]+-)?pmp(?:-v\d+)?", c):
                            caps["pmp"] = True
            if depth < 4:
                walk(full, depth + 1)

    walk(base, 0)
    return caps


def _input(transport=None):
    names = [(sysfs.read("/sys/class/input/%s/device/name" % n) or "").lower()
             for n in sysfs.listdir("/sys/class/input") if re.fullmatch(r"event\d+", n)]
    if transport is None:
        has_spi = any(name.startswith("apple spi ") for name in names)
        has_mtp = any(name.startswith("apple mtp ") for name in names)
        transport = "spi" if (has_spi and not has_mtp) else "mtp"
    prefix = "apple spi " if transport == "spi" else "apple mtp "
    devs = [name for name in names if name.startswith(prefix)]
    return {"transport": transport,
            "keyboard": any("keyboard" in n for n in devs),
            "trackpad": any("multi-touch" in n or "trackpad" in n for n in devs)}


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


def _power(dt_pmp=False):
    bindings = set()
    has_pmp_dev = False
    for node in sysfs.listdir("/sys/bus/platform/devices"):
        if node.endswith(".pmp"):
            has_pmp_dev = True
        path = "/sys/bus/platform/devices/" + node
        driver = sysfs.basename_of_link(path + "/driver")
        if driver in ("apple-pmp", "apple_pmp", "apple-clpc", "apple_clpc"):
            bindings.add(driver[6:])
    temps = []
    out_of_range = []
    ignored_inactive = 0
    for dev in sysfs.listdir("/sys/class/hwmon"):
        path = "/sys/class/hwmon/" + dev
        for attr in sysfs.listdir(path):
            m = re.fullmatch(r"temp(\d+)_input", attr)
            if not m:
                continue
            v = sysfs.read_int(path + "/" + attr)
            if v is None:
                continue
            if v <= 0:
                ignored_inactive += 1
                continue
            c = round(v / 1000.0, 3)
            if v < 110000:
                temps.append(c)
            else:
                label = sysfs.read("%s/temp%s_label" % (path, m.group(1))) or ("%s/%s" % (dev, attr))
                out_of_range.append({"sensor": label, "temp_C": c})
    return {"bound": sorted(bindings),
            "pmp_present": bool(dt_pmp or has_pmp_dev or "pmp" in bindings),
            "sensors": len(temps),
            "ignored_inactive": ignored_inactive,
            "min_C": min(temps, default=None),
            "peak_C": max(temps, default=None),
            "out_of_range": out_of_range}


def _fans():
    entries = []
    invalid = []
    for f in fans.fans():
        label = f["label"]
        rpm, lo, hi = f["rpm"], f["min"], f["max"]
        issues = []
        if rpm is None:
            issues.append("rpm unreadable")
        elif rpm < 0:
            issues.append("negative rpm %d" % rpm)
        if lo is not None and lo < 0:
            issues.append("negative min %d" % lo)
        if hi is not None and hi <= 0:
            issues.append("non-positive max %d" % hi)
        if lo is not None and hi is not None and lo > hi:
            issues.append("min %d > max %d" % (lo, hi))
        entries.append({
            "hwmon": f["hwmon"], "name": f["name"], "fan": f["fan"],
            "label": label, "rpm": rpm, "min": lo, "max": hi, "sane": not issues,
        })
        if issues:
            invalid.append("%s (%s)" % (label, ", ".join(issues)))
    return {"present": bool(entries), "count": len(entries), "fans": entries, "invalid": invalid}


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
        raise Mismatch("power drivers or built-in input endpoints changed")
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

    dt_caps, dt_error = timed(_dt_caps, 9)
    if dt_error or dt_caps is None:
        check("dt", False, dt_error or "DT probe failed")
        dt_caps = {"spi_hid": False, "mtp": False, "pmp": False}
    if require_mtp or dt_caps["mtp"]:
        input_transport = "mtp"
    elif dt_caps["spi_hid"]:
        input_transport = "spi"
    else:
        input_transport = None

    for name, fn in (("sleep", _sleep), ("kernel", _kernel), ("outputs", _outputs),
                     ("input", lambda: _input(input_transport)), ("usb", _usb), ("radios", _radios),
                     ("power", lambda: _power(dt_caps["pmp"])), ("fans", _fans)):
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
        inp = details["input"]
        prefix = inp.get("transport", "mtp")
        for name in ("keyboard", "trackpad"):
            present = bool(inp.get(name))
            check("%s.%s" % (prefix, name), present,
                  "event endpoint present" if present else "missing built-in endpoint")
    if "radios" in details:
        r = details["radios"]
        check("wifi.link", r["linked"], "Wi-Fi linked" if r["linked"] else "no Wi-Fi link",
              "warn" if r["wifi"] else "fail")
        check("bluetooth.power", r["powered"], "HCI powered" if r["powered"] else "no confirmed powered HCI",
              "warn" if r["hci"] else "fail")
    if "power" in details:
        p = details["power"]
        check("thermal.readings", bool(p["sensors"]),
              "%d hwmon channels, peak %s C" % (p["sensors"], p["peak_C"]))
        if p["out_of_range"]:
            bad = ", ".join("%s=%.1f C" % (o["sensor"], o["temp_C"]) for o in p["out_of_range"][:5])
            check("thermal.bounds", False,
                  "out-of-range temperature (expected < 110 C): %s" % bad)
        elif p["sensors"]:
            check("thermal.bounds", True,
                  "all %d active channels < 110 C (min %.1f C, peak %.1f C)" % (
                      p["sensors"], p["min_C"], p["peak_C"]))
        else:
            check("thermal.bounds", False, "no valid positive temperature sensors")
        if p.get("pmp_present"):
            check("pmp", "pmp" in p["bound"],
                  "bound" if "pmp" in p["bound"] else "no bound platform device")
        else:
            rows.append(gates._row("pmp", "pass", "not applicable (no PMP node in DT)"))
        if require_clpc:
            check("clpc", "clpc" in p["bound"],
                  "bound" if "clpc" in p["bound"] else "no bound platform device")
    if "fans" in details:
        fl = details["fans"]
        if not fl["present"]:
            rows.append(gates._row("fans", "pass", "not applicable (fanless; no fan channels)"))
        elif fl["invalid"]:
            check("fans", False, "%d fan(s), invalid: %s" % (fl["count"], "; ".join(fl["invalid"])))
        else:
            summary = ", ".join("%s %d rpm" % (f["label"], f["rpm"]) for f in fl["fans"])
            check("fans", True, "%d fan(s) readable (%s)" % (fl["count"], summary))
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
