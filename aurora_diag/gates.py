# SPDX-License-Identifier: MIT
"""Board-agnostic shipping validation gates (`aurora-diag gate`).

Each gate runs bounded, read-only or headless validation probes wrapped in
`probe.timed`, checks kernel error deltas in dmesg where applicable, redacts
output strings through `privacy.Redactor`, and returns a structured
`aurora-diag/gate` document with exit code:

    0  pass
    1  warn or skip
    2  fail
"""

import json
import os
import re
import shutil
import statistics
import subprocess
import sys
import tempfile
import time

from . import comparison, demos, display, edid, gpu, kms, privacy, sources, subsystems, sysfs
from .probe import timed

SCHEMA = "aurora-diag/gate"
SCHEMA_VERSION = 1

LEVEL_EXIT = {"pass": 0, "warn": 1, "skip": 1, "fail": 2}

GPU_FAULT_RE = re.compile(r"\b(agx|asahi|aurora|gpu|dart|iommu|fault|wedged|hung|timeout|mmu)\b", re.I)
VIDEO_FAULT_RE = re.compile(r"\b(v4l2|avd|ave|videobuf|media|dart|iommu|fault|timeout)\b", re.I)
DISPLAY_FAULT_RE = re.compile(r"\b(dcp|dcpext|appledrm|drm|edid|link.?train|underrun|timeout|fault)\b", re.I)

POWER_RAIL_LABELS = {
    "pstr": ("Total System Power", "PSTR", "SMC PSTR"),
    "pdbr": ("SMC PDBR", "PDBR", "Display Backlight Power"),
    "phpc": ("Heatpipe Power", "SMC PHPC", "PHPC"),
    "pmvc": ("SMC PMVC", "PMVC"),
    "pzc0": ("SMC PZC0", "PZC0"),
}

STATELESS_DECODERS = (
    ("h264", "v4l2slh264dec", (
        ("x264enc", "I420"),
        ("avenc_h264", "I420"),
        ("openh264enc", "I420"),
        ("v4l2h264enc", "NV12"),
    ), "h264parse"),
    ("h265", "v4l2slh265dec", (
        ("x265enc", "I420"),
        ("avenc_hevc", "I420"),
        ("v4l2h265enc", "NV12"),
    ), "h265parse"),
    ("vp9", "v4l2slvp9dec", (
        ("vp9enc", "I420"),
        ("avenc_vp9", "I420"),
    ), "vp9parse"),
    ("av1", "v4l2slav1dec", (
        ("av1enc", "I420"),
        ("svtav1enc", "I420"),
        ("rav1enc", "I420"),
    ), "av1parse"),
)

V4L2_ENCODERS = ("h264_v4l2m2m", "hevc_v4l2m2m")


def _row(name, level, reason, **extra):
    r = {"name": name, "level": level, "reason": reason}
    r.update(extra)
    return r


def _summarize(checks):
    counts = {"pass": 0, "warn": 0, "skip": 0, "fail": 0}
    for c in checks:
        lvl = c.get("level", "warn")
        counts[lvl] = counts.get(lvl, 0) + 1
    if counts["fail"]:
        result, rc = "fail", 2
    elif counts["warn"]:
        result, rc = "warn", 1
    elif counts["skip"]:
        result, rc = "skip", 1
    else:
        result, rc = "pass", 0
    return result, rc, counts


def _finalize(gate_name, machine, checks, details, elapsed_s, redactor=None, gates=None):
    result, rc, counts = _summarize(checks)
    doc = {
        "schema": SCHEMA,
        "version": SCHEMA_VERSION,
        "gate": gate_name,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host": os.uname().nodename,
        "kernel": os.uname().release,
        "machine": machine.as_dict() if machine else {},
        "result": result,
        "exit": rc,
        "counts": counts,
        "checks": checks,
        "details": details,
        "elapsed_s": round(elapsed_s, 3),
        "redacted": True,
    }
    if gates is not None:
        doc["gates"] = gates
    red = redactor if redactor is not None else privacy.for_report()
    return red.tree(doc)


def _dmesg_fresh(levels="emerg,alert,crit,err"):
    subsystems._dmesg_cache.pop(levels, None)
    return subsystems.dmesg(levels)


def _dmesg_delta(before, after):
    if before is None or after is None:
        return None
    if not before:
        return list(after)
    if len(after) >= len(before) and after[:len(before)] == before:
        return list(after[len(before):])
    max_k = min(len(before), len(after))
    for k in range(max_k, 0, -1):
        if before[-k:] == after[:k]:
            return list(after[k:])
    return list(after)


def _check_dmesg_delta(name, before, after, rx):
    delta = _dmesg_delta(before, after)
    if delta is None:
        return _row(name, "warn", "dmesg unreadable; could not verify kernel error delta"), None
    hits = [subsystems.clean(line) for line in delta if rx.search(line)]
    if hits:
        return _row(name, "fail", "%d new kernel error(s): %s" % (len(hits), hits[0][:140]), lines=hits[:10]), hits
    return _row(name, "pass", "0 new matching kernel errors (%d total new dmesg err lines)" % len(delta)), []


def _run_cmd(cmd, timeout, env=None):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           stdin=subprocess.DEVNULL, env=env)
        return r.returncode, r.stdout, r.stderr, None
    except subprocess.TimeoutExpired:
        return None, "", "", "timed out after %gs" % timeout
    except OSError as e:
        return None, "", "", str(e)


# -- gate: gpu-scale ----------------------------------------------------------

def _gpu_sample(dev):
    attrs = gpu.driver_attrs(dev["path"])
    stats = {}
    for fname, (_, text) in attrs.items():
        if text and ("stats" in fname or "busy_ns" in text):
            kv = gpu._kv(text)
            if kv:
                stats.update(kv)
    clients = gpu.fdinfo_clients()
    drv = dev.get("driver")
    engines_ns = {}
    matched = 0
    for c in clients:
        if drv and c.get("drm-driver") and c.get("drm-driver") != drv:
            continue
        matched += 1
        for k, v in c.items():
            if k.startswith("drm-engine-") and not k.startswith("drm-engine-capacity"):
                m = re.match(r"(\d+)", str(v))
                if m:
                    eng = k[len("drm-engine-"):]
                    engines_ns[eng] = engines_ns.get(eng, 0) + int(m.group(1))
    busy = stats.get("busy_ns")
    compute_ns = None
    if drv == "aurora-g16":
        # CDM time is separate from the 3D busy counter on this driver.
        text = sysfs.read_timeout("/sys/kernel/debug/aurora-g16/stats", timeout=1)
        match = re.search(r"^compute: .*?\bbusy_us (\d+)", text or "", re.M)
        if match:
            compute_ns = int(match[1]) * 1000
    return {
        "compute_ns": compute_ns,
        "busy_ns": busy if isinstance(busy, int) else None,
        "pstate": stats.get("pstate"),
        "util_device_percent": stats.get("util_device_percent"),
        "engines_ns": engines_ns,
        "total_engine_ns": sum(engines_ns.values()),
        "client_count": matched,
    }


def _pick_gpu_workload(node):
    if node and sysfs.exists(node):
        # Match the launcher's isolated import path, including installed layouts.
        root = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
        code = ("import runpy,sys; sys.path.insert(0, sys.argv[1]); "
                "runpy.run_module('aurora_diag.glload', run_name='__main__')")
        return "gles-compute", [sys.executable, "-IB", "-c", code, root, node], None
    gb = shutil.which("gpubench-vk")
    if gb:
        return "gpubench-vk", [gb, "--test", "compute.light", "--depths", "1", "--warmup-ms", "100",
                               "--runs", "1", "--run-ms", "500", "--verify"], None
    return None, None, None


def gate_gpu_scale(machine, timeout=15.0, idle_wait=0.3, redactor=None):
    t0 = time.monotonic()
    checks = []
    details = {"gpus": []}

    dmesg_before, _ = timed(_dmesg_fresh, min(timeout, 5.0))
    gs, gerr = timed(gpu.gpus, min(timeout, 5.0))
    if gerr:
        checks.append(_row("gpu.discovery", "fail", "GPU discovery " + gerr))
        return _finalize("gpu-scale", machine, checks, details, time.monotonic() - t0, redactor=redactor)
    if not gs:
        checks.append(_row("gpu.discovery", "fail", "no DRM render device found"))
        return _finalize("gpu-scale", machine, checks, details, time.monotonic() - t0, redactor=redactor)

    checks.append(_row("gpu.discovery", "pass", "%d render device(s): %s" % (
        len(gs), ", ".join(d.get("driver") or d["device"] for d in gs))))

    dev = next((d for d in gs if (d.get("driver") or "").startswith(("aurora", "asahi"))), gs[0])
    opp, oerr = timed(gpu.opp_table_hz, min(timeout, 5.0), dev["path"])
    opp_mhz = []
    if oerr:
        checks.append(_row("gpu.opp_table", "warn", "OPP table probe " + oerr))
        opp = []
    elif opp and any(h >= 1000000 for h in opp):
        opp_mhz = [round(h / 1e6, 1) for h in opp if h >= 1000000]
        checks.append(_row("gpu.opp_table", "pass", "%d OPP states (%g-%g MHz)" % (len(opp_mhz), min(opp_mhz), max(opp_mhz))))
    else:
        checks.append(_row("gpu.opp_table", "warn", "no usable static GPU frequencies in DT"))

    before, berr = timed(_gpu_sample, min(timeout, 5.0), dev)
    if berr:
        checks.append(_row("gpu.counters", "fail", "before-load sample " + berr))
        before = {"busy_ns": None, "engines_ns": {}, "total_engine_ns": 0, "client_count": 0}

    wname, wcmd, wenv = _pick_gpu_workload(dev.get("render_node"))
    during = None
    after = None
    after_idle = None
    workload_info = {"tool": wname}

    if not wcmd:
        checks.append(_row("gpu.workload", "skip", "no render node or gpubench-vk workload"))
    else:
        proc = None
        werr = None
        wrc = None
        try:
            proc = subprocess.Popen(wcmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                    stdin=subprocess.DEVNULL, text=True, env=wenv)
            if idle_wait > 0:
                time.sleep(min(idle_wait, 0.2))
            during, _ = timed(_gpu_sample, min(timeout, 3.0), dev)
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
                if proc.returncode == 0 and wname == "gles-compute":
                    result = json.loads(stdout)
                    if not isinstance(result, dict) or result.get("verified_words") != 6 or not result.get("dispatches"):
                        raise ValueError("missing compute readback")
                    workload_info.update(result)
                wrc = proc.returncode
                if wrc != 0 and stderr:
                    workload_info["stderr_tail"] = stderr.strip().splitlines()[-1][:200]
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                werr = "timed out after %gs" % timeout
        except (OSError, ValueError) as e:
            werr = str(e)

        workload_info["returncode"] = wrc
        if werr:
            checks.append(_row("gpu.workload", "fail", "%s %s" % (wname, werr)))
        elif wrc != 0:
            checks.append(_row("gpu.workload", "fail", "%s exited %d" % (wname, wrc)))
        else:
            checks.append(_row("gpu.workload", "pass", "%s completed cleanly" % wname))

        after, aerr = timed(_gpu_sample, min(timeout, 5.0), dev)
        t_idle0 = time.monotonic_ns()
        if idle_wait > 0:
            time.sleep(idle_wait)
        after_idle, ierr = timed(_gpu_sample, min(timeout, 5.0), dev)
        dt_idle_ns = max(1, time.monotonic_ns() - t_idle0)

        if werr is None and wrc == 0:
            if aerr or after is None or ierr or after_idle is None:
                errs = []
                if aerr or after is None:
                    errs.append("post-load sample " + (aerr or "failed"))
                if ierr or after_idle is None:
                    errs.append("post-idle sample " + (ierr or "failed"))
                checks.append(_row("gpu.scaling", "fail", "; ".join(errs)))
            else:
                key = "compute_ns" if all(isinstance(x.get("compute_ns"), int)
                                          for x in (before, after, after_idle)) else "busy_ns"
                peak_busy = max((x[key] for x in (during, after) if x and x.get(key) is not None), default=None)
                peak_eng = max(
                    [x["total_engine_ns"] for x in (during, after) if x] or [0]
                )
                busy_delta = (peak_busy - before[key]) if (peak_busy is not None and before.get(key) is not None) else None
                eng_delta = peak_eng - before.get("total_engine_ns", 0)
                has_counters = (busy_delta is not None) or bool(before.get("engines_ns") or (during and during.get("engines_ns")) or after.get("engines_ns"))

                initial = before.get("pstate")
                states = [s["pstate"] for s in (during, after) if s and isinstance(s.get("pstate"), int)]
                if not isinstance(initial, int) or not states or max(states) <= initial:
                    checks.append(_row("gpu.pstate", "warn", "no measured rise in GPU performance state"))
                else:
                    checks.append(_row("gpu.pstate", "pass", "GPU pstate %d to %d" % (initial, max(states))))
                if not has_counters:
                    checks.append(_row("gpu.scaling", "warn", "neither busy_ns nor drm-engine-* counters exposed"))
                else:
                    rose = (busy_delta is not None and busy_delta > 0) or (eng_delta > 0)
                    idle_busy_delta = (after_idle[key] - after[key]) if (
                        after_idle.get(key) is not None and after.get(key) is not None) else None
                    idle_eng_delta = after_idle.get("total_engine_ns", 0) - after.get("total_engine_ns", 0)
                    if busy_delta is not None and busy_delta > 0 and idle_busy_delta is not None:
                        returned_idle = 0 <= idle_busy_delta < dt_idle_ns / 4
                    else:
                        returned_idle = 0 <= idle_eng_delta < dt_idle_ns / 4

                    if not rose:
                        checks.append(_row("gpu.scaling", "warn",
                                           "GPU counters did not rise under %s (busy_delta=%s, engine_delta=%d ns)" % (
                                               wname, busy_delta, eng_delta)))
                    elif not returned_idle:
                        checks.append(_row("gpu.scaling", "warn",
                                           "GPU counters rose under load but stayed active during idle window"))
                    else:
                        checks.append(_row("gpu.scaling", "pass",
                                           "activity rose under load (busy_delta=%s ns, engine_delta=%d ns) and returned to idle" % (
                                               busy_delta, eng_delta)))

    dmesg_after, _ = timed(_dmesg_fresh, min(timeout, 5.0))
    drow, dlines = _check_dmesg_delta("gpu.dmesg", dmesg_before, dmesg_after, GPU_FAULT_RE)
    checks.append(drow)

    details["gpus"].append({
        "device": dev.get("device"),
        "driver": dev.get("driver"),
        "render_node": dev.get("render_node"),
        "opp_MHz": opp_mhz,
        "samples": {"before": before, "during": during, "after": after, "after_idle": after_idle},
    })
    details["workload"] = workload_info
    details["dmesg_faults"] = dlines
    return _finalize("gpu-scale", machine, checks, details, time.monotonic() - t0, redactor=redactor)


# -- gate: video --------------------------------------------------------------

def _gst_has_element(gst_inspect, name, timeout):
    if not gst_inspect:
        return True
    rc, _, _, err = _run_cmd([gst_inspect, name], min(timeout, 5.0))
    return err is None and rc == 0


def _gst_encoder_init_error(err_out):
    """True when GStreamer failed in the feeder encoder (`gate_enc`), not `gate_dec`."""
    if not err_out:
        return False
    has_enc_err = bool(re.search(
        r"ERROR:\s+from element\s+\S+:gate_enc:|Failed to create OpenH264 encoder",
        err_out))
    has_dec_err = bool(re.search(
        r"ERROR:\s+from element\s+\S+:gate_dec:",
        err_out))
    return has_enc_err and not has_dec_err


def _gst_error_summary(err_out, rc):
    lines = [ln.strip() for ln in (err_out or "").splitlines() if ln.strip()]
    for ln in lines:
        if ln.startswith("ERROR: from element"):
            return ln[:140]
    return lines[-1][:140] if lines else "exit %d" % rc


def _va_decode(ffmpeg, node, codec, timeout):
    """Require hardware surfaces and count the downloaded frames on VA-only images."""
    encoder, options = {
        "h264": ("libx264", ["-preset", "ultrafast"]),
        "h265": ("libx265", ["-preset", "ultrafast", "-x265-params", "pools=1"]),
        "vp9": ("libvpx-vp9", ["-deadline", "realtime"]),
        "av1": ("libaom-av1", ["-cpu-used", "8"]),
    }[codec]
    common = [ffmpeg, "-nostdin", "-hide_banner", "-loglevel", "error"]
    with tempfile.TemporaryDirectory(prefix="aurora-diag-video-") as tmp:
        clip = os.path.join(tmp, "fixture.mkv")
        rc, _, stderr, err = _run_cmd(common + [
            "-f", "lavfi", "-i", "testsrc2=size=320x240:rate=30",
            "-frames:v", "5", "-c:v", encoder, "-threads", "2", *options, clip], timeout)
        if err or rc != 0:
            return "skip", "cannot generate fixture with " + encoder
        rc, out, stderr, err = _run_cmd(common + [
            "-xerror", "-hwaccel", "vaapi", "-hwaccel_device", node,
            "-hwaccel_output_format", "vaapi", "-i", clip, "-vf", "hwdownload,format=nv12",
            "-frames:v", "5", "-f", "framecrc", "-"], timeout)
        if err or rc != 0:
            return "fail", err or _gst_error_summary(stderr, rc)
        frames = len(re.findall(r"^0,.*0x[0-9a-f]+\s*$", out, re.M))
        return ("pass" if frames == 5 else "fail"), "VA-API downloaded %d/5 frames" % frames


def gate_video(machine, timeout=30.0, redactor=None):
    t0 = time.monotonic()
    checks = []
    details = {"v4l2": {}, "vaapi": {}, "decode": {}, "encode": {}}

    dmesg_before, _ = timed(_dmesg_fresh, min(timeout, 5.0))

    dec_info, derr = timed(demos.v4l2_device, min(timeout, 5.0), r"(?i)avd|decoder")
    enc_info, eerr = timed(demos.v4l2_device, min(timeout, 5.0), r"(?i)ave|encoder")
    dec_node = dec_info[0] if (not derr and dec_info) else None
    enc_node = enc_info[0] if (not eerr and enc_info) else None
    details["v4l2"] = {
        "decoder": {"node": dec_node, "device": dec_info[1], "media": dec_info[2]} if dec_node else None,
        "encoder": {"node": enc_node, "device": enc_info[1], "media": enc_info[2]} if enc_node else None,
    }
    if dec_node or enc_node:
        parts = []
        if dec_node:
            parts.append("decoder=%s" % dec_node)
        if enc_node:
            parts.append("encoder=%s" % enc_node)
        checks.append(_row("video.v4l2", "pass", ", ".join(parts)))
    else:
        checks.append(_row("video.v4l2", "warn", "no AVD/AVE V4L2 video nodes discovered"))

    # VA-API check
    vainfo = shutil.which("vainfo")
    if not vainfo:
        checks.append(_row("video.vaapi", "skip", "vainfo not installed"))
    else:
        res, verr = timed(_run_cmd, min(timeout, 10.0), [vainfo], min(timeout, 10.0))
        if verr:
            checks.append(_row("video.vaapi", "fail", "vainfo " + verr))
        else:
            rc, out, err_out, cmd_err = res
            if cmd_err:
                checks.append(_row("video.vaapi", "fail", "vainfo " + cmd_err))
            elif rc != 0:
                tail = (err_out or out).strip().splitlines()[-1:] or [""]
                checks.append(_row("video.vaapi", "fail", "vainfo exited %d: %s" % (rc, tail[0][:120])))
            else:
                vld = [ln.strip() for ln in out.splitlines() if "VAEntrypointVLD" in ln]
                details["vaapi"]["vld_profiles"] = vld
                if vld:
                    checks.append(_row("video.vaapi", "pass", "%d VAEntrypointVLD profile(s)" % len(vld)))
                else:
                    checks.append(_row("video.vaapi", "warn", "vainfo succeeded but reported no VAEntrypointVLD profiles"))

    # Stateless GStreamer decode checks
    gst_launch = shutil.which("gst-launch-1.0")
    gst_inspect = shutil.which("gst-inspect-1.0")
    per_codec_timeout = min(timeout, 10.0)
    if not gst_launch:
        checks.append(_row("video.decode", "skip", "gst-launch-1.0 not installed"))
    else:
        for codec, dec_elem, enc_cands, parser in STATELESS_DECODERS:
            cname = "video.decode.%s" % codec
            has_dec, ierr = timed(_gst_has_element, min(timeout, 5.0), gst_inspect, dec_elem, timeout)
            if ierr or not has_dec:
                details["decode"][codec] = {"element": dec_elem, "status": "skip"}
                checks.append(_row(cname, "skip", "%s element not available" % dec_elem))
                continue
            avail_encs = []
            for cand, raw_fmt in enc_cands:
                ok_enc, _ = timed(_gst_has_element, min(timeout, 5.0), gst_inspect, cand, timeout)
                if ok_enc:
                    avail_encs.append((cand, raw_fmt))
            if not avail_encs:
                cand_names = "/".join(c for c, _ in enc_cands)
                details["decode"][codec] = {"element": dec_elem, "status": "skip"}
                checks.append(_row(cname, "skip", "no encoder (%s) to feed %s" % (cand_names, dec_elem)))
                continue
            enc_errors = []
            handled = False
            for enc_elem, raw_fmt in avail_encs:
                cmd = [
                    gst_launch, "-q",
                    "videotestsrc", "num-buffers=5", "!",
                    "video/x-raw,format=%s,width=320,height=240,framerate=30/1" % raw_fmt, "!",
                    enc_elem, "name=gate_enc", "!", parser, "!",
                    dec_elem, "name=gate_dec", "!", "fakesink",
                ]
                res, rerr = timed(_run_cmd, per_codec_timeout + 1.0, cmd, per_codec_timeout)
                if rerr:
                    details["decode"][codec] = {"element": dec_elem, "encoder": enc_elem, "status": "fail", "error": rerr}
                    checks.append(_row(cname, "fail", "%s %s" % (dec_elem, rerr)))
                    handled = True
                    break
                rc, _, err_out, cmd_err = res
                if cmd_err:
                    details["decode"][codec] = {"element": dec_elem, "encoder": enc_elem, "status": "fail", "error": cmd_err}
                    checks.append(_row(cname, "fail", "%s %s" % (dec_elem, cmd_err)))
                    handled = True
                    break
                if rc == 0:
                    details["decode"][codec] = {"element": dec_elem, "encoder": enc_elem, "status": "pass"}
                    checks.append(_row(cname, "pass", "%s decoded 5 frames to fakesink (via %s)" % (dec_elem, enc_elem)))
                    handled = True
                    break
                tail = _gst_error_summary(err_out, rc)
                if _gst_encoder_init_error(err_out):
                    enc_errors.append("%s (%s)" % (enc_elem, tail))
                    continue
                details["decode"][codec] = {"element": dec_elem, "encoder": enc_elem, "status": "fail", "error": tail}
                checks.append(_row(cname, "fail", "%s failed: %s" % (dec_elem, tail)))
                handled = True
                break
            if not handled:
                why = "; ".join(enc_errors)
                details["decode"][codec] = {"element": dec_elem, "status": "skip", "error": why}
                checks.append(_row(cname, "skip", "no working encoder to feed %s: %s" % (dec_elem, why[:140])))

    # Distros may ship the VA-API request driver without GStreamer codecs.
    # Only fill missing coverage. Never retry a decoder failure as a pass.
    ffmpeg = shutil.which("ffmpeg")
    if ffmpeg and details["vaapi"].get("vld_profiles") and any(
            c["name"].startswith("video.decode") and c["level"] == "skip" for c in checks):
        devs, _ = timed(gpu.gpus, 5)
        node = next((d.get("render_node") for d in devs or []
                     if (d.get("driver") or "").startswith(("asahi", "aurora"))), None)
        if node:
            checks = [c for c in checks if c["name"] != "video.decode"]
            for codec, *_ in STATELESS_DECODERS:
                if details["decode"].get(codec, {}).get("status", "skip") != "skip":
                    continue
                name = "video.decode." + codec
                checks = [c for c in checks if c["name"] != name]
                status, reason = _va_decode(ffmpeg, node, codec, per_codec_timeout)
                details["decode"][codec] = {"element": "ffmpeg-vaapi", "status": status}
                checks.append(_row(name, status, reason))

    # V4L2 M2M encode checks
    if not ffmpeg:
        checks.append(_row("video.encode", "skip", "ffmpeg not installed"))
    else:
        for enc in V4L2_ENCODERS:
            ename = "video.encode.%s" % enc
            cmd = [
                ffmpeg, "-hide_banner", "-loglevel", "error",
                "-f", "lavfi", "-i", "testsrc2=size=320x240:rate=30",
                "-frames:v", "5", "-pix_fmt", "nv12",
                "-c:v", enc, "-f", "null", "-",
            ]
            res, rerr = timed(_run_cmd, per_codec_timeout + 1.0, cmd, per_codec_timeout)
            if rerr:
                details["encode"][enc] = {"status": "fail", "error": rerr}
                checks.append(_row(ename, "fail", "%s %s" % (enc, rerr)))
                continue
            rc, _, err_out, cmd_err = res
            if cmd_err:
                details["encode"][enc] = {"status": "fail", "error": cmd_err}
                checks.append(_row(ename, "fail", "%s %s" % (enc, cmd_err)))
            elif rc == 0:
                details["encode"][enc] = {"status": "pass"}
                checks.append(_row(ename, "pass", "%s encoded 5 frames to null" % enc))
            else:
                tail = err_out.strip().splitlines()[-1][:140] if err_out.strip() else "exit %d" % rc
                missing_hw = (not enc_node) and bool(re.search(
                    r"unknown encoder|could not find a valid device|no such file", err_out, re.I))
                lvl = "skip" if missing_hw else "fail"
                details["encode"][enc] = {"status": lvl, "error": tail}
                checks.append(_row(ename, lvl, "%s %s: %s" % (enc, "unavailable" if missing_hw else "failed", tail)))

    dmesg_after, _ = timed(_dmesg_fresh, min(timeout, 5.0))
    drow, dlines = _check_dmesg_delta("video.dmesg", dmesg_before, dmesg_after, VIDEO_FAULT_RE)
    checks.append(drow)
    details["dmesg_faults"] = dlines
    return _finalize("video", machine, checks, details, time.monotonic() - t0, redactor=redactor)


# -- gate: power --------------------------------------------------------------

def _power_sample():
    out = {}
    hw = sources.hwmon()
    for rail, labels in POWER_RAIL_LABELS.items():
        r = next((x for x in hw if x.get("cat") == "power" and x.get("unit") == "W"
                  and x.get("attr", "").endswith("_input")
                  and x.get("label") in labels
                  and isinstance(x.get("value"), (int, float))), None)
        if r is not None:
            out[rail] = float(r["value"])
    if "pstr" in out and "pdbr" in out:
        out["non_display_W"] = round(out["pstr"] - out["pdbr"], 3)
    psy = sources.power_supply()
    bat = next((x for x in psy if x.get("cat") == "battery" and x.get("attr") == "power_now"
                and isinstance(x.get("value"), (int, float))), None)
    if bat is not None:
        out["battery_power_W"] = float(bat["value"])
    return out


def gate_power(machine, duration=30.0, max_pstr_w=None, interval=1.0, redactor=None, scenario="unspecified"):
    t0 = time.monotonic()
    checks = []
    duration = max(0.0, float(duration))
    interval = max(0.01, float(interval))
    n_samples = max(1, int(round(duration / interval))) if duration > 0 else 1

    series = {}
    sample_errors = 0
    for i in range(n_samples):
        s, serr = timed(_power_sample, 5.0)
        if serr or s is None:
            sample_errors += 1
        else:
            for k, v in s.items():
                series.setdefault(k, []).append(v)
        if i + 1 < n_samples:
            time.sleep(interval)

    rails = {}
    for k, vals in sorted(series.items()):
        rails[k] = {
            "min_W": round(min(vals), 3),
            "median_W": round(statistics.median(vals), 3),
            "max_W": round(max(vals), 3),
            "samples": len(vals),
        }

    details = {
        "scenario": scenario,
        "duration_s": duration,
        "interval_s": interval,
        "requested_samples": n_samples,
        "sample_errors": sample_errors,
        "rails": rails,
        "baseline": None,
    }

    if sample_errors or ("pstr" in rails and rails["pstr"]["samples"] != n_samples):
        checks.append(_row("power.samples", "warn", "incomplete power sample window"))
    if not rails:
        checks.append(_row("power.rails", "fail", "no macsmc_hwmon or battery power rails exposed"))
    elif "pstr" not in rails:
        checks.append(_row("power.rails", "warn",
                           "Total System Power (PSTR) rail not exposed (found: %s)" % ", ".join(sorted(rails))))
    else:
        p = rails["pstr"]
        nd = rails.get("non_display_W")
        extra = "; non_display median %.2f W" % nd["median_W"] if nd else ""
        checks.append(_row("power.rails", "pass",
                           "PSTR median %.2f W (min %.2f, max %.2f, n=%d)%s" % (
                               p["median_W"], p["min_W"], p["max_W"], p["samples"], extra)))

    if max_pstr_w is not None:
        if "pstr" not in rails:
            checks.append(_row("power.max_watts", "warn", "cannot evaluate --max-watts without PSTR rail"))
        else:
            med = rails["pstr"]["median_W"]
            if med <= max_pstr_w:
                checks.append(_row("power.max_watts", "pass",
                                   "PSTR median %.2f W <= %.2f W limit" % (med, max_pstr_w)))
            else:
                checks.append(_row("power.max_watts", "fail",
                                   "PSTR median %.2f W exceeds %.2f W limit" % (med, max_pstr_w)))

    try:
        base = comparison.load_baseline()
    except (OSError, ValueError) as e:
        details["baseline"] = {"error": str(e)}
        checks.append(_row("power.baseline", "warn", "baseline unavailable: %s" % e))
    else:
        compat = machine.compatible if machine else []
        matches = base["machine"] in (compat or [])
        binfo = {"machine": base["machine"], "matches": matches}
        if matches and scenario == "idle" and "pstr" in rails:
            bm = next((m for m in base["metrics"] if m["id"] == "idle.pstr"), None)
            if bm and bm["value"]:
                delta_pct = round(100.0 * (rails["pstr"]["median_W"] / bm["value"] - 1.0), 2)
                binfo["idle_pstr_W"] = bm["value"]
                binfo["delta_pct"] = delta_pct
                lvl = "pass" if delta_pct <= 25.0 else "warn"
                checks.append(_row("power.baseline", lvl,
                                   "PSTR median %.2f W vs %s baseline %.2f W (%+.1f%%)" % (
                                       rails["pstr"]["median_W"], base["machine"], bm["value"], delta_pct)))
        details["baseline"] = binfo

    return _finalize("power", machine, checks, details, time.monotonic() - t0, redactor=redactor)


# -- gate: display ------------------------------------------------------------

def _kms_connectors():
    """Map full sysfs connector name (cardN-TYPE-I) to KMS connector dict."""
    out = {}
    base = "/sys/class/drm"
    for entry in sysfs.listdir(base):
        if "-" in entry or not entry.startswith("card"):
            continue
        st = kms.card_state("/dev/dri/" + entry)
        if not isinstance(st, dict) or st.get("error"):
            continue
        for c in st.get("connectors", []):
            if c.get("name"):
                out["%s-%s" % (entry, c["name"])] = c
    return out


def _kms_props_summary(kconn):
    if not kconn:
        return {}
    props = kconn.get("props") or {}
    pv = lambda n: (props.get(n) or {}).get("value")
    modes = kconn.get("modes") or []
    max_hz = max((m["refresh_Hz"] for m in modes if isinstance(m.get("refresh_Hz"), (int, float))), default=None)
    crtc = kconn.get("crtc") or {}
    vrr_cap = pv("vrr_capable")
    return {
        "vrr_capable": bool(vrr_cap) if vrr_cap is not None else None,
        "vrr_enabled": bool((crtc.get("props") or {}).get("VRR_ENABLED", {}).get("value")) if crtc else None,
        "active_mode": crtc.get("mode") if crtc else None,
        "max_refresh_Hz": max_hz,
        "promotion": bool(vrr_cap and max_hz and max_hz > 60) if vrr_cap is not None else None,
        "link_status": pv("link-status"),
        "max_bpc": pv("max bpc"),
        "hdr_metadata": bool(pv("HDR_OUTPUT_METADATA")) if "HDR_OUTPUT_METADATA" in props else None,
    }


def _mode_label(conn, info):
    mode = info.get("active_mode")
    if mode:
        return "%sx%s@%s Hz active" % (mode.get("w"), mode.get("h"), mode.get("refresh_Hz"))
    return "%s advertised, active mode unknown" % conn["modes"][0]


def gate_display(machine, require_external=False, redactor=None):
    t0 = time.monotonic()
    checks = []
    details = {"internal": None, "external": []}

    dmesg_before, _ = timed(_dmesg_fresh, 5.0)
    kmap, _ = timed(_kms_connectors, 5.0)
    kmap = kmap or {}

    panel, ierr = timed(display.internal, 5.0)
    ext, eerr = timed(display.external_connectors, 5.0)
    if ierr:
        checks.append(_row("display.internal", "fail", "internal panel probe " + ierr))
        panel = None
    if eerr:
        checks.append(_row("display.external", "fail", "external connector probe " + eerr))
        ext = []

    connected_ext = [c for c in (ext or []) if c.get("status") == "connected"
                     and not c["connector"].startswith(("Virtual-", "Writeback-"))]

    if panel is not None:
        pblob = edid.edid_file("/sys/class/drm/%s/edid" % panel["name"])
        ped = display._edid_summary(edid.edid(pblob)) if pblob else None
        kinfo = _kms_props_summary(kmap.get(panel["name"]))
        details["internal"] = dict(panel, edid=ped, kms=kinfo)
        if panel.get("status") != "connected":
            checks.append(_row("display.internal", "fail", "%s status is %s" % (panel["name"], panel.get("status"))))
        elif not panel.get("modes") and not kinfo.get("active_mode"):
            checks.append(_row("display.internal", "fail", "%s has no modes" % panel["name"]))
        elif kinfo.get("link_status") == "Bad":
            checks.append(_row("display.internal", "fail", "%s DRM link-status is Bad" % panel["name"]))
        elif ped and "error" in ped:
            checks.append(_row("display.internal", "fail", "%s EDID invalid: %s" % (panel["name"], ped["error"])))
        else:
            mode_str = _mode_label(panel, kinfo)
            promo = " ProMotion" if kinfo.get("promotion") else (" VRR" if kinfo.get("vrr_capable") else "")
            checks.append(_row("display.internal", "pass", "%s connected (%s%s)" % (panel["name"], mode_str, promo)))
    elif not ierr:
        if connected_ext:
            checks.append(_row("display.internal", "pass", "no internal panel (desktop/headless) with external display"))
        else:
            checks.append(_row("display.internal", "fail", "no connected internal or external display found"))

    if not eerr:
        if not connected_ext:
            if require_external:
                checks.append(_row("display.external", "fail", "no connected external display (--require-external)"))
            else:
                checks.append(_row("display.external", "pass", "no external display connected (not required)"))
        else:
            for c in connected_ext:
                kinfo = _kms_props_summary(kmap.get(c["name"]))
                rec = dict(c, kms=kinfo)
                details["external"].append(rec)
                cname = "display.external.%s" % c["connector"]
                ced = c.get("edid")
                if not ced or "error" in ced:
                    why = ced["error"] if isinstance(ced, dict) and "error" in ced else "no EDID"
                    checks.append(_row(cname, "fail", "%s EDID unparseable (%s)" % (c["name"], why)))
                elif not c.get("modes") and not kinfo.get("active_mode"):
                    checks.append(_row(cname, "fail", "%s has no active or available modes" % c["name"]))
                elif kinfo.get("link_status") == "Bad":
                    checks.append(_row(cname, "fail", "%s DRM link-status is Bad" % c["name"]))
                elif c.get("enabled") != "enabled":
                    checks.append(_row(cname, "warn", "%s connected with EDID (%s) but not enabled" % (
                        c["name"], ced.get("manufacturer") or "unknown")))
                else:
                    mode_str = _mode_label(c, kinfo)
                    vrr_tag = " VRR" if (kinfo.get("vrr_capable") or ced.get("vrr_hint")) else ""
                    hdr_tag = " HDR" if ced.get("hdr") else ""
                    checks.append(_row(cname, "pass", "%s %s (%s%s%s)" % (
                        c["name"], ced.get("manufacturer") or "EDID ok", mode_str, vrr_tag, hdr_tag)))

    dmesg_after, _ = timed(_dmesg_fresh, 5.0)
    drow, dlines = _check_dmesg_delta("display.dmesg", dmesg_before, dmesg_after, DISPLAY_FAULT_RE)
    checks.append(drow)
    details["dmesg_faults"] = dlines
    return _finalize("display", machine, checks, details, time.monotonic() - t0, redactor=redactor)


# -- gate: all ----------------------------------------------------------------

def gate_all(machine, timeout=15.0, video_timeout=30.0, duration=30.0,
             max_pstr_w=None, require_external=False, redactor=None, platform=None):
    t0 = time.monotonic()
    red = redactor if redactor is not None else privacy.for_report()
    sub = {}
    if platform is not None:
        from .platform_gate import gate_platform
        sub["platform"] = gate_platform(machine, redactor=red, **platform)
    sub.update({
        "gpu-scale": gate_gpu_scale(machine, timeout=timeout, redactor=red),
        "video": gate_video(machine, timeout=video_timeout, redactor=red),
        "power": gate_power(machine, duration=duration, max_pstr_w=max_pstr_w, redactor=red),
        "display": gate_display(machine, require_external=require_external, redactor=red),
    })
    checks = []
    for gname, doc in sub.items():
        for c in doc["checks"]:
            checks.append(dict(c, gate=gname))
    return _finalize("shipping" if platform is not None else "all", machine, checks, {},
                     time.monotonic() - t0, redactor=red, gates=sub)


# -- formatting ---------------------------------------------------------------

def render(doc):
    lines = ["gate %s: %s (%d pass, %d warn, %d skip, %d fail, %.2fs)" % (
        doc["gate"], doc["result"].upper(),
        doc["counts"]["pass"], doc["counts"]["warn"],
        doc["counts"]["skip"], doc["counts"]["fail"],
        doc["elapsed_s"])]
    w = max((len(c["name"]) for c in doc["checks"]), default=12)
    w = min(w, 36)
    for c in doc["checks"]:
        lines.append("  %-4s  %-*s  %s" % (c["level"].upper(), w, c["name"][:w], c["reason"]))
    return "\n".join(lines) + "\n"
