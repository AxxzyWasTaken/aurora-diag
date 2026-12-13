# SPDX-License-Identifier: MIT
"""Unit tests for display.external_connectors() and aurora_diag.gates."""

import io
import json
import os
import struct
import sys
import tempfile
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from aurora_diag import cli, display, gates, log, privacy, subsystems, sysfs  # noqa: E402
from aurora_diag.machine import Machine  # noqa: E402


def _w(root, path, content, mode=0o644):
    p = os.path.join(root, path.lstrip("/"))
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if isinstance(content, bytes):
        with open(p, "wb") as f:
            f.write(content)
    else:
        with open(p, "w") as f:
            f.write(content)
    os.chmod(p, mode)


def _make_edid(mfg_code=0x0610, prod=0x1234, name="Studio Display", serial_text="C02SECRET999",
               vmin=48, vmax=120, hdr=True):
    """Build a minimal valid 256-byte EDID (base block + CTA-861 HDR/VRR block)."""
    b = bytearray(128)
    b[0:8] = b"\x00\xff\xff\xff\xff\xff\xff\x00"
    b[8] = (mfg_code >> 8) & 0xff
    b[9] = mfg_code & 0xff
    struct.pack_into("<H", b, 10, prod)
    struct.pack_into("<I", b, 12, 0xdeadbeef)  # numeric serial (must never be decoded)
    b[16] = 1
    b[17] = 35  # year 2025
    b[18] = 1
    b[19] = 4   # EDID 1.4
    b[20] = 0xa5  # digital, 10 bpc, DisplayPort
    b[21] = 60
    b[22] = 34
    b[24] = 0x01  # continuous frequency (for vrr_hint)
    # Descriptor 1 (54..72): preferred timing 3840x2160@60Hz
    # clock = 533250 kHz -> 53325 (10 kHz units)
    struct.pack_into("<H", b, 54, 53325)
    ha, hb = 3840, 160
    va, vb = 2160, 62
    b[56] = ha & 0xff
    b[57] = hb & 0xff
    b[58] = ((ha >> 8) << 4) | ((hb >> 8) & 0xf)
    b[59] = va & 0xff
    b[60] = vb & 0xff
    b[61] = ((va >> 8) << 4) | ((vb >> 8) & 0xf)
    # Descriptor 2 (72..90): monitor name (tag 0xfc)
    b[72:77] = b"\x00\x00\x00\xfc\x00"
    nm = (name[:13]).encode("ascii")
    b[77:77 + len(nm)] = nm
    # Descriptor 3 (90..108): monitor serial (tag 0xff, must never appear in output)
    b[90:95] = b"\x00\x00\x00\xff\x00"
    sn = (serial_text[:13]).encode("ascii")
    b[95:95 + len(sn)] = sn
    # Descriptor 4 (108..126): range limits (tag 0xfd)
    b[108:113] = b"\x00\x00\x00\xfd\x00"
    b[113] = vmin
    b[114] = vmax
    b[115] = 30
    b[116] = 250
    b[117] = 60  # 600 MHz
    b[126] = 1   # 1 extension block
    b[127] = (-sum(b[:127])) & 0xff

    ext = bytearray(128)
    ext[0] = 0x02  # CTA-861
    ext[1] = 0x03
    pos = 4
    if hdr:
        # Extended tag 7, sub-tag 6 (HDR static metadata): PQ + HLG, static type 1
        payload = bytes([0x06, 0x0c, 0x01, 100, 80, 10])
        ext[pos] = (7 << 5) | len(payload)
        ext[pos + 1:pos + 1 + len(payload)] = payload
        pos += 1 + len(payload)
    # HDMI Forum VRR block (tag 3, OUI 0xc45dd8)
    hf = bytes([0xd8, 0x5d, 0xc4, 1, 0, 0, 0, 0x02, 0, 48, 120])
    ext[pos] = (3 << 5) | len(hf)
    ext[pos + 1:pos + 1 + len(hf)] = hf
    pos += 1 + len(hf)
    ext[2] = pos
    ext[3] = 0x40
    ext[127] = (-sum(ext[:127])) & 0xff
    return bytes(b + ext)


class GateTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "root")
        os.makedirs(self.root)
        self._old_root = sysfs.ROOT
        self._old_env_root = os.environ.get("AURORA_DIAG_ROOT")
        self._old_env_log = os.environ.get("AURORA_DIAG_LOG")
        os.environ["AURORA_DIAG_ROOT"] = self.root
        os.environ["AURORA_DIAG_LOG"] = os.path.join(self.tmp.name, "log.jsonl")
        sysfs.ROOT = self.root
        subsystems._dmesg_cache.clear()
        log.setup(path=os.environ["AURORA_DIAG_LOG"])
        self._build_base_tree()

    def tearDown(self):
        sysfs.ROOT = self._old_root
        subsystems._dmesg_cache.clear()
        if self._old_env_root is None:
            os.environ.pop("AURORA_DIAG_ROOT", None)
        else:
            os.environ["AURORA_DIAG_ROOT"] = self._old_env_root
        if self._old_env_log is None:
            os.environ.pop("AURORA_DIAG_LOG", None)
        else:
            os.environ["AURORA_DIAG_LOG"] = self._old_env_log
        self.tmp.cleanup()

    def _build_base_tree(self, compat=b"apple,j616c\0apple,t6041\0apple,arm-platform\0"):
        _w(self.root, "/proc/device-tree/compatible", compat)
        _w(self.root, "/proc/device-tree/model", b"Apple MacBook Pro Test\0")
        _w(self.root, "/proc/device-tree/serial-number", b"C02TOPSECRET\0")

    def _redactor(self):
        return privacy.Redactor(names=["alice"], hosts=["secret-mac"], secrets=["C02TOPSECRET"], uuids=True)


class TestExternalConnectors(GateTestBase):
    def test_external_connectors_excludes_internal_and_parses_edid(self):
        edid_bytes = _make_edid(name="Pro Display", serial_text="SN9999999")
        _w(self.root, "/sys/class/drm/card1-eDP-1/status", "connected\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/enabled", "enabled\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/dpms", "On\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/modes", "3456x2234\n")
        _w(self.root, "/sys/class/drm/card1-DSI-1/status", "disconnected\n")
        _w(self.root, "/sys/class/drm/card1-DP-1/status", "connected\n")
        _w(self.root, "/sys/class/drm/card1-DP-1/enabled", "enabled\n")
        _w(self.root, "/sys/class/drm/card1-DP-1/dpms", "On\n")
        _w(self.root, "/sys/class/drm/card1-DP-1/modes", "3840x2160\n2560x1440\n")
        _w(self.root, "/sys/class/drm/card1-DP-1/edid", edid_bytes)
        _w(self.root, "/sys/class/drm/card1-HDMI-A-1/status", "disconnected\n")
        _w(self.root, "/sys/class/drm/card1-HDMI-A-1/enabled", "disabled\n")

        ext = display.external_connectors()
        names = [c["connector"] for c in ext]
        self.assertEqual(names, ["DP-1", "HDMI-A-1"])
        dp = ext[0]
        self.assertEqual(dp["status"], "connected")
        self.assertEqual(dp["enabled"], "enabled")
        self.assertEqual(dp["modes"], ["3840x2160", "2560x1440"])
        self.assertEqual(dp["edid"]["manufacturer"], "APP")
        self.assertEqual(dp["edid"]["preferred"]["width"], 3840)
        self.assertEqual(dp["edid"]["preferred"]["height"], 2160)
        self.assertEqual(dp["edid"]["range_vertical_Hz"], [48, 120])
        self.assertTrue(dp["edid"]["vrr_hint"])
        self.assertTrue(dp["edid"]["hdr"])
        self.assertNotIn("SN9999999", json.dumps(dp))
        self.assertIsNone(ext[1]["edid"])


class TestGateGpuScale(GateTestBase):
    def _add_gpu(self, busy_ns=1000000, engine_ns=500000):
        dev_real = "/sys/devices/platform/soc/206400000.gpu"
        _w(self.root, dev_real + "/agx_stats", "busy_ns %d\npstate 2\n" % busy_ns)
        os.makedirs(os.path.join(self.root, "sys/bus/platform/drivers/aurora"), exist_ok=True)
        drv_link = os.path.join(self.root, dev_real.lstrip("/"), "driver")
        if not os.path.lexists(drv_link):
            os.symlink(os.path.join(self.root, "sys/bus/platform/drivers/aurora"), drv_link)
        dt_gpu = "/sys/firmware/devicetree/base/soc/gpu@206400000"
        _w(self.root, dt_gpu + "/operating-points-v2", struct.pack(">I", 0x42))
        of_link = os.path.join(self.root, dev_real.lstrip("/"), "of_node")
        if not os.path.lexists(of_link):
            os.symlink(os.path.join(self.root, dt_gpu.lstrip("/")), of_link)
        dt_opp = "/sys/firmware/devicetree/base/soc/opp-table-gpu"
        _w(self.root, dt_opp + "/phandle", struct.pack(">I", 0x42))
        _w(self.root, dt_opp + "/opp00/opp-hz", struct.pack(">Q", 396000000))
        _w(self.root, dt_opp + "/opp01/opp-hz", struct.pack(">Q", 1398000000))

        drm_render = os.path.join(self.root, "sys/class/drm/renderD128")
        os.makedirs(drm_render, exist_ok=True)
        dev_link = os.path.join(drm_render, "device")
        if not os.path.lexists(dev_link):
            os.symlink(os.path.join(self.root, dev_real.lstrip("/")), dev_link)

        _w(self.root, "/proc/1234/comm", "gpubench-vk\n")
        _w(self.root, "/proc/1234/fdinfo/5",
           "drm-driver:\taurora\ndrm-client-id:\t7\ndrm-engine-compute:\t%d ns\n" % engine_ns)
        return dev_real

    def test_gpu_scale_pass_rise_and_idle(self):
        dev_real = self._add_gpu(busy_ns=1_000_000, engine_ns=500_000)

        class FakeProc:
            returncode = 0

            def communicate(self, timeout=None):
                _w(self_ref.root, dev_real + "/agx_stats", "busy_ns 50000000\npstate 8\n")
                _w(self_ref.root, "/proc/1234/fdinfo/5",
                   "drm-driver:\taurora\ndrm-client-id:\t7\ndrm-engine-compute:\t45000000 ns\n")
                return ("ok", "")

        self_ref = self
        with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/gpubench-vk" if n == "gpubench-vk" else None), \
             mock.patch("subprocess.Popen", return_value=FakeProc()), \
             mock.patch.object(subsystems, "dmesg", return_value=["existing err"]):
            doc = gates.gate_gpu_scale(Machine(), timeout=5.0, idle_wait=0.01, redactor=self._redactor())

        self.assertEqual(doc["schema"], "aurora-diag/gate")
        self.assertEqual(doc["version"], 1)
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["exit"], 0)
        self.assertEqual(doc["details"]["gpus"][0]["opp_MHz"], [396.0, 1398.0])

    def test_gpu_scale_skip_without_workload(self):
        self._add_gpu()
        with mock.patch("shutil.which", return_value=None), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_gpu_scale(Machine(), timeout=5.0, idle_wait=0.0, redactor=self._redactor())
        self.assertEqual(doc["result"], "skip")
        self.assertEqual(doc["exit"], 1)

    def test_gpu_scale_fail_on_new_dmesg_fault(self):
        self._add_gpu()
        dmesg_seq = [[], ["apple-dart 206000000.dart: DART page fault at 0x1000"]]

        class FakeProc:
            returncode = 0

            def communicate(self, timeout=None):
                return ("", "")

        with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/vulkaninfo" if n == "vulkaninfo" else None), \
             mock.patch("subprocess.Popen", return_value=FakeProc()), \
             mock.patch.object(subsystems, "dmesg", side_effect=lambda levels="emerg,alert,crit,err": dmesg_seq.pop(0)):
            doc = gates.gate_gpu_scale(Machine(), timeout=5.0, idle_wait=0.0, redactor=self._redactor())
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["exit"], 2)
        drow = next(c for c in doc["checks"] if c["name"] == "gpu.dmesg")
        self.assertEqual(drow["level"], "fail")

    def test_gpu_scale_fail_when_no_gpu(self):
        with mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_gpu_scale(Machine(), timeout=5.0, idle_wait=0.0, redactor=self._redactor())
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["exit"], 2)

    def test_gpu_scale_opp_probe_error_warns_without_crashing(self):
        self._add_gpu()
        with mock.patch.object(gates.gpu, "opp_table_hz", side_effect=OSError("boom")), \
             mock.patch("shutil.which", return_value=None), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_gpu_scale(Machine(), timeout=5.0, idle_wait=0.0, redactor=self._redactor())
        self.assertEqual(doc["details"]["gpus"][0]["opp_MHz"], [])
        orow = next(c for c in doc["checks"] if c["name"] == "gpu.opp_table")
        self.assertEqual(orow["level"], "warn")
        self.assertEqual(doc["exit"], 1)

    def test_gpu_scale_post_workload_sample_errors_fail_and_propagate(self):
        self._add_gpu(busy_ns=1_000_000, engine_ns=500_000)

        class FakeProc:
            returncode = 0

            def communicate(self, timeout=None):
                return ("ok", "")

        good = {"busy_ns": 1_000_000, "engines_ns": {}, "total_engine_ns": 0, "client_count": 0}
        for fail_idx, label in ((2, "post-load"), (3, "post-idle")):
            calls = {"n": 0}

            def sample_side_effect(dev):
                idx = calls["n"]
                calls["n"] += 1
                if idx == fail_idx:
                    raise OSError("sample io error")
                return dict(good)

            with self.subTest(missing=label), \
                 mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/gpubench-vk" if n == "gpubench-vk" else None), \
                 mock.patch("subprocess.Popen", return_value=FakeProc()), \
                 mock.patch.object(gates, "_gpu_sample", side_effect=sample_side_effect), \
                 mock.patch.object(subsystems, "dmesg", return_value=[]):
                doc = gates.gate_gpu_scale(Machine(), timeout=5.0, idle_wait=0.0, redactor=self._redactor())
                self.assertEqual(doc["result"], "fail")
                self.assertEqual(doc["exit"], 2)
                srow = next(c for c in doc["checks"] if c["name"] == "gpu.scaling")
                self.assertEqual(srow["level"], "fail")
                self.assertIn(label, srow["reason"])

            calls["n"] = 0
            with self.subTest(missing=label, via="all"), \
                 mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/gpubench-vk" if n == "gpubench-vk" else None), \
                 mock.patch("subprocess.Popen", return_value=FakeProc()), \
                 mock.patch.object(gates, "_gpu_sample", side_effect=sample_side_effect), \
                 mock.patch.object(subsystems, "dmesg", return_value=[]):
                all_doc = gates.gate_all(Machine(), timeout=5.0, video_timeout=2.0, duration=0.0, redactor=self._redactor())
                self.assertEqual(all_doc["result"], "fail")
                self.assertEqual(all_doc["exit"], 2)
                srow = next(c for c in all_doc["checks"] if c["name"] == "gpu.scaling")
                self.assertEqual(srow["level"], "fail")


class TestGateVideo(GateTestBase):
    def _add_v4l2(self):
        for vid, name, plat in (("video0", "apple-avd decoder", "270000000.avd"),
                                ("video1", "apple-ave encoder", "271000000.ave")):
            pdir = "/sys/devices/platform/" + plat
            os.makedirs(os.path.join(self.root, pdir.lstrip("/")), exist_ok=True)
            vdir = "/sys/class/video4linux/" + vid
            _w(self.root, vdir + "/name", name + "\n")
            os.symlink(os.path.join(self.root, pdir.lstrip("/")), os.path.join(self.root, vdir.lstrip("/"), "device"))

    def test_video_pass_all_probes(self):
        self._add_v4l2()

        def fake_run(cmd, **kwargs):
            r = mock.Mock(returncode=0, stdout="", stderr="")
            if os.path.basename(cmd[0]) == "vainfo":
                r.stdout = "VAProfileH264High : VAEntrypointVLD\nVAProfileHEVCMain : VAEntrypointVLD\n"
            return r

        with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
             mock.patch("subprocess.run", side_effect=fake_run), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_video(Machine(), timeout=5.0, redactor=self._redactor())

        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["exit"], 0)
        self.assertEqual(doc["details"]["v4l2"]["decoder"]["node"], "/dev/video0")
        self.assertEqual(doc["details"]["v4l2"]["encoder"]["node"], "/dev/video1")
        self.assertEqual(len(doc["details"]["decode"]), 4)
        self.assertEqual(len(doc["details"]["encode"]), 2)

    def test_video_skip_when_tools_missing(self):
        self._add_v4l2()
        with mock.patch("shutil.which", return_value=None), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_video(Machine(), timeout=5.0, redactor=self._redactor())
        self.assertEqual(doc["result"], "skip")
        self.assertEqual(doc["exit"], 1)

    def test_video_fail_on_dmesg_error(self):
        self._add_v4l2()
        seq = [[], ["apple-avd 270000000.avd: v4l2 decode timeout"]]

        def fake_run(cmd, **kwargs):
            r = mock.Mock(returncode=0, stdout="VAProfileH264High : VAEntrypointVLD\n", stderr="")
            return r

        with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
             mock.patch("subprocess.run", side_effect=fake_run), \
             mock.patch.object(subsystems, "dmesg", side_effect=lambda levels="emerg,alert,crit,err": seq.pop(0)):
            doc = gates.gate_video(Machine(), timeout=5.0, redactor=self._redactor())
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["exit"], 2)

    def test_video_h264_falls_back_from_noopenh264_stub_to_v4l2_encoder(self):
        self._add_v4l2()
        present = {
            "v4l2slh264dec", "openh264enc", "v4l2h264enc",
            "v4l2slh265dec", "v4l2h265enc",
            "v4l2slvp9dec", "vp9enc",
            "v4l2slav1dec", "av1enc",
        }
        seen_cmds = []

        def fake_run(cmd, **kwargs):
            seen_cmds.append(cmd)
            prog = os.path.basename(cmd[0])
            if prog == "vainfo":
                return mock.Mock(returncode=0, stdout="VAProfileH264High : VAEntrypointVLD\n", stderr="")
            if prog == "gst-inspect-1.0":
                return mock.Mock(returncode=0 if cmd[1] in present else 1, stdout="", stderr="")
            if prog == "gst-launch-1.0" and "openh264enc" in cmd:
                err = (
                    "ERROR: from element /GstPipeline:pipeline0/GstOpenh264Enc:gate_enc: "
                    "Could not initialize supporting library.\n"
                    "Failed to create OpenH264 encoder.\n"
                    "ERROR: pipeline doesn't want to preroll.\n"
                )
                return mock.Mock(returncode=1, stdout="", stderr=err)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
             mock.patch("subprocess.run", side_effect=fake_run), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_video(Machine(), timeout=5.0, redactor=self._redactor())

        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["exit"], 0)
        self.assertEqual(doc["details"]["decode"]["h264"]["status"], "pass")
        self.assertEqual(doc["details"]["decode"]["h264"]["encoder"], "v4l2h264enc")
        self.assertEqual(doc["details"]["decode"]["h265"]["status"], "pass")
        self.assertEqual(doc["details"]["decode"]["h265"]["encoder"], "v4l2h265enc")
        v4l2_h264_cmds = [c for c in seen_cmds if os.path.basename(c[0]) == "gst-launch-1.0" and "v4l2h264enc" in c]
        self.assertTrue(any("format=NV12" in " ".join(c) for c in v4l2_h264_cmds))

    def test_video_h264_skips_when_only_stub_encoder_exists(self):
        self._add_v4l2()
        present = {"v4l2slh264dec", "openh264enc"}

        def fake_run(cmd, **kwargs):
            prog = os.path.basename(cmd[0])
            if prog == "vainfo":
                return mock.Mock(returncode=0, stdout="VAProfileH264High : VAEntrypointVLD\n", stderr="")
            if prog == "gst-inspect-1.0":
                return mock.Mock(returncode=0 if cmd[1] in present else 1, stdout="", stderr="")
            if prog == "gst-launch-1.0" and "openh264enc" in cmd:
                err = (
                    "ERROR: from element /GstPipeline:pipeline0/GstOpenh264Enc:gate_enc: "
                    "Could not initialize supporting library.\n"
                    "Failed to create OpenH264 encoder.\n"
                    "ERROR: pipeline doesn't want to preroll.\n"
                )
                return mock.Mock(returncode=1, stdout="", stderr=err)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
             mock.patch("subprocess.run", side_effect=fake_run), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_video(Machine(), timeout=5.0, redactor=self._redactor())

        self.assertEqual(doc["details"]["decode"]["h264"]["status"], "skip")
        hrow = next(c for c in doc["checks"] if c["name"] == "video.decode.h264")
        self.assertEqual(hrow["level"], "skip")
        self.assertNotEqual(doc["result"], "fail")

    def test_video_h264_real_decoder_error_still_fails(self):
        self._add_v4l2()
        present = {"v4l2slh264dec", "openh264enc", "v4l2h264enc"}

        def fake_run(cmd, **kwargs):
            prog = os.path.basename(cmd[0])
            if prog == "vainfo":
                return mock.Mock(returncode=0, stdout="VAProfileH264High : VAEntrypointVLD\n", stderr="")
            if prog == "gst-inspect-1.0":
                return mock.Mock(returncode=0 if cmd[1] in present else 1, stdout="", stderr="")
            if prog == "gst-launch-1.0" and "v4l2slh264dec" in cmd:
                err = (
                    "ERROR: from element /GstPipeline:pipeline0/GstV4l2SlH264Dec:gate_dec: "
                    "Failed to allocate output buffer.\n"
                    "ERROR: pipeline doesn't want to preroll.\n"
                )
                return mock.Mock(returncode=1, stdout="", stderr=err)
            return mock.Mock(returncode=0, stdout="", stderr="")

        with mock.patch("shutil.which", side_effect=lambda n: "/usr/bin/" + n), \
             mock.patch("subprocess.run", side_effect=fake_run), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_video(Machine(), timeout=5.0, redactor=self._redactor())

        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["exit"], 2)
        self.assertEqual(doc["details"]["decode"]["h264"]["status"], "fail")
        hrow = next(c for c in doc["checks"] if c["name"] == "video.decode.h264")
        self.assertEqual(hrow["level"], "fail")
        self.assertIn("gate_dec", hrow["reason"])


class TestGatePower(GateTestBase):
    def _add_power(self, pstr_uw=6_500_000, pdbr_uw=1_500_000):
        h = "/sys/class/hwmon/hwmon1"
        _w(self.root, h + "/name", "macsmc_hwmon\n", 0o444)
        rails = [
            (1, "Total System Power", pstr_uw),
            (2, "SMC PDBR", pdbr_uw),
            (3, "Heatpipe Power", 2_200_000),
            (4, "SMC PMVC", 800_000),
            (5, "SMC PZC0", 1_100_000),
        ]
        for idx, label, uw in rails:
            _w(self.root, "%s/power%d_label" % (h, idx), label + "\n", 0o444)
            _w(self.root, "%s/power%d_input" % (h, idx), "%d\n" % uw, 0o444)
        b = "/sys/class/power_supply/macsmc-battery"
        _w(self.root, b + "/type", "Battery\n", 0o444)
        _w(self.root, b + "/power_now", "6400000\n", 0o444)

    def test_power_pass_and_non_display_math(self):
        self._add_power(pstr_uw=6_500_000, pdbr_uw=1_500_000)
        doc = gates.gate_power(Machine(), duration=0.0, max_pstr_w=10.0, redactor=self._redactor())
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["exit"], 0)
        rails = doc["details"]["rails"]
        self.assertAlmostEqual(rails["pstr"]["median_W"], 6.5)
        self.assertAlmostEqual(rails["pdbr"]["median_W"], 1.5)
        self.assertAlmostEqual(rails["non_display_W"]["median_W"], 5.0)
        self.assertAlmostEqual(rails["battery_power_W"]["median_W"], 6.4)

    def test_power_fail_exceeds_max_watts(self):
        self._add_power(pstr_uw=18_000_000, pdbr_uw=2_000_000)
        doc = gates.gate_power(Machine(), duration=0.0, max_pstr_w=12.0, redactor=self._redactor())
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["exit"], 2)

    def test_power_matching_baseline(self):
        self._build_base_tree(compat=b"apple,j616s\0apple,t6040\0apple,arm-platform\0")
        self._add_power(pstr_uw=5_000_000, pdbr_uw=1_000_000)
        doc = gates.gate_power(Machine(), duration=0.0, redactor=self._redactor(), scenario="idle")
        self.assertTrue(doc["details"]["baseline"]["matches"])
        self.assertIn("delta_pct", doc["details"]["baseline"])
        self.assertEqual(doc["exit"], 0)


class TestGateDisplay(GateTestBase):
    def _add_internal(self):
        _w(self.root, "/sys/class/drm/card1-eDP-1/status", "connected\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/enabled", "enabled\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/dpms", "On\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/modes", "3456x2234\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/edid", _make_edid(name="Color LCD"))

    def _add_external(self, edid_blob=None):
        _w(self.root, "/sys/class/drm/card1-DP-1/status", "connected\n")
        _w(self.root, "/sys/class/drm/card1-DP-1/enabled", "enabled\n")
        _w(self.root, "/sys/class/drm/card1-DP-1/dpms", "On\n")
        _w(self.root, "/sys/class/drm/card1-DP-1/modes", "3840x2160\n")
        if edid_blob is not None:
            _w(self.root, "/sys/class/drm/card1-DP-1/edid", edid_blob)

    def test_display_pass_internal_and_external(self):
        self._add_internal()
        self._add_external(_make_edid(name="External 4K"))
        with mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_display(Machine(), require_external=True, redactor=self._redactor())
        self.assertEqual(doc["result"], "pass")
        self.assertEqual(doc["exit"], 0)
        self.assertEqual(len(doc["details"]["external"]), 1)

    def test_display_fail_require_external_missing(self):
        self._add_internal()
        with mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_display(Machine(), require_external=True, redactor=self._redactor())
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["exit"], 2)

    def test_display_fail_bad_external_edid(self):
        self._add_internal()
        self._add_external(b"not-a-valid-edid")
        with mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_display(Machine(), require_external=False, redactor=self._redactor())
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["exit"], 2)

    def test_display_fail_bad_internal_link_status(self):
        self._add_internal()
        self._add_external(_make_edid(name="External 4K"))
        kmap = {
            "card1-eDP-1": {"props": {"link-status": {"value": "Bad"}}, "modes": [], "crtc": {}},
        }
        with mock.patch.object(gates, "_kms_connectors", return_value=kmap), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_display(Machine(), require_external=True, redactor=self._redactor())
        self.assertEqual(doc["result"], "fail")
        self.assertEqual(doc["exit"], 2)
        irow = next(c for c in doc["checks"] if c["name"] == "display.internal")
        self.assertEqual(irow["level"], "fail")
        self.assertIn("link-status is Bad", irow["reason"])

    def test_display_external_probe_error_emits_single_fail_row(self):
        self._add_internal()
        for req in (False, True):
            with self.subTest(require_external=req), \
                 mock.patch.object(display, "external_connectors", side_effect=OSError("drm err")), \
                 mock.patch.object(subsystems, "dmesg", return_value=[]):
                doc = gates.gate_display(Machine(), require_external=req, redactor=self._redactor())
            self.assertEqual(doc["result"], "fail")
            self.assertEqual(doc["exit"], 2)
            ext_rows = [c for c in doc["checks"] if c["name"] == "display.external"]
            self.assertEqual(len(ext_rows), 1)
            self.assertEqual(ext_rows[0]["level"], "fail")


class TestGatePrivacyAndCli(GateTestBase):
    def test_privacy_redaction_strips_host_user_ip_serial(self):
        _w(self.root, "/sys/class/drm/card1-eDP-1/status", "connected\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/enabled", "enabled\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/modes", "3456x2234\n")
        dmesg_seq = [[], ["appledrm: dcp fault for /home/alice/test from 192.168.1.42 serial C02TOPSECRET on secret-mac"]]

        with mock.patch.object(subsystems, "dmesg", side_effect=lambda levels="emerg,alert,crit,err": dmesg_seq.pop(0)):
            doc = gates.gate_display(Machine(), require_external=False, redactor=self._redactor())

        blob = json.dumps(doc)
        self.assertTrue(doc["redacted"])
        self.assertNotIn("alice", blob)
        self.assertNotIn("192.168.1.42", blob)
        self.assertNotIn("C02TOPSECRET", blob)
        self.assertNotIn("secret-mac", blob)
        self.assertIn("/home/<user>", blob)
        self.assertIn("<ip>", blob)
        self.assertIn("<serial>", blob)
        self.assertIn("<host>", blob)

    def test_cli_gate_power_json(self):
        h = "/sys/class/hwmon/hwmon1"
        _w(self.root, h + "/name", "macsmc_hwmon\n", 0o444)
        _w(self.root, h + "/power1_label", "Total System Power\n", 0o444)
        _w(self.root, h + "/power1_input", "5200000\n", 0o444)
        buf = io.StringIO()
        with mock.patch.object(privacy, "for_report", return_value=self._redactor()), \
             mock.patch("sys.stdout", buf):
            rc = cli.main(["gate", "power", "--seconds", "0", "--max-watts", "8", "--json"])
        self.assertEqual(rc, 0)
        doc = json.loads(buf.getvalue())
        self.assertEqual(doc["schema"], "aurora-diag/gate")
        self.assertEqual(doc["gate"], "power")
        self.assertEqual(doc["exit"], 0)

    def test_gate_all_and_render(self):
        h = "/sys/class/hwmon/hwmon1"
        _w(self.root, h + "/name", "macsmc_hwmon\n", 0o444)
        _w(self.root, h + "/power1_label", "Total System Power\n", 0o444)
        _w(self.root, h + "/power1_input", "5200000\n", 0o444)
        _w(self.root, "/sys/class/drm/card1-eDP-1/status", "connected\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/enabled", "enabled\n")
        _w(self.root, "/sys/class/drm/card1-eDP-1/modes", "3456x2234\n")
        with mock.patch("shutil.which", return_value=None), \
             mock.patch.object(subsystems, "dmesg", return_value=[]):
            doc = gates.gate_all(Machine(), timeout=2.0, video_timeout=2.0, duration=0.0, redactor=self._redactor())
        self.assertEqual(doc["schema"], "aurora-diag/gate")
        self.assertEqual(doc["gate"], "all")
        self.assertEqual(set(doc["gates"].keys()), {"gpu-scale", "video", "power", "display"})
        self.assertEqual(doc["exit"], 2)  # no GPU in this minimal tree
        rendered = gates.render(doc)
        self.assertIn("gate all: FAIL", rendered)
        self.assertIn("power.rails", rendered)


if __name__ == "__main__":
    unittest.main()
