"""Tests for rsv_inspect (python -m unittest). Synthetic files are built in code; nothing is downloaded."""

import ast
import contextlib
import hashlib
import io
import json
import os
import random
import shutil
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import rsv_inspect  # noqa: E402
from rsv_inspect import (CONFIRMED_NO_REFERENCE_MODES, LAZACLIP_LINE, VERDICT_TEXT, WINDOW_BYTES,  # noqa: E402
                         analyze_windows, normalize_model, probe_path)

SRC = os.path.join(ROOT, "rsv_inspect.py")
# Optional files, never shipped with this repository; the tests that need them are skipped when a variable is unset:
#   RSV_INSPECT_SAMPLE            synthetic sample lazaclip-sample.rsv (ffmpeg test pattern, no camera footage)
#   RSV_INSPECT_PROBE_JS          video-probe.js, the browser checker this tool is ported from (needs node)
#   RSV_INSPECT_CAMERA_SAMPLES    directory with original camera files
SAMPLE = os.environ.get("RSV_INSPECT_SAMPLE")
SAMPLE_SHA256 = "749e91ef6d0d849b96db7572477510523b89e4eca65d5b8a791a877c8e5cf8c7"
VIDEO_PROBE_JS = os.environ.get("RSV_INSPECT_PROBE_JS")
CAMERA_SAMPLES = os.environ.get("RSV_INSPECT_CAMERA_SAMPLES")

# Exact wording of the two texts that mention Lazaclip (changes go through review first).
C1 = ("From the authors of this tool: Lazaclip, a paid Windows program for rebuilding interrupted Sony .RSV "
      "recordings. https://rsv.aphexcoding.tech/?src=gh")
C2 = {
    True: "Lazaclip has rebuilt recordings from this camera and recording mode without a reference file in our tests.",
    False: "Lazaclip needs a reference clip (a short healthy recording from the same camera and settings).",
    None: "Not tested yet for this camera or recording mode.",
}

# Result of probe() from video-probe.js on the synthetic sample lazaclip-sample.rsv (node 22, 2026-12-19).
SAMPLE_EXPECTED = {
    "container": "mp4", "brand": "XAVC", "codec": "h264", "codec_tag": None, "width": 1920, "height": 1080, "fps": 25,
    "duration_estimate_s": None, "damage": "no_moov",
    "sony": {"detected": True, "model": None, "model_name": None, "model_source": None, "mode": None,
             "recoverable_without_reference": None},
}

# ---------------------------------------------------------------- building minimal MP4 boxes


def be16(v):
    return struct.pack(">H", v)


def be32(v):
    return struct.pack(">I", v)


def be64(v):
    return struct.pack(">Q", v)


def s(text):
    return text.encode("latin-1")


def zeros(n):
    return bytes(n)


def box(type_, *parts):
    body = b"".join(parts)
    return be32(8 + len(body)) + s(type_) + body


def full_box(type_, version, flags, *parts):
    return box(type_, be32((version << 24) | flags), *parts)


# SPS/PPS: 1280x720 30p (x264) and FX3 XAVC S 4K 59.94p 4:2:0 8-bit (parameter sets only, no picture)
SPS_720P = bytes.fromhex("6764001facd9405005bb0110000003001000000303c0f1831960")
PPS_720P = bytes.fromhex("68ebe3cb22c0")
SPS_FX3 = bytes.fromhex("27640034acd300f0010fb016a020202800003e90001d4c07860004a6200009896977971c3000253100004c4b4bbcb87c"
                        "22114580")
PPS_FX3 = bytes.fromhex("28ee35388ffff11fffe23fffc47fff88ffff11fffe23fffffffffffffffc47fffffffffffffff5")


# HEVC parameter sets like XAVC HS (3840x2160 4:2:2 10-bit, Main 4:2:2 10): VPS/SPS/PPS from x265 encoding one
# frame of the ffmpeg testsrc2 pattern; timing_info 24000/1001 (23.976p) added to the VPS, as cameras write it.
VPS_HS = bytes.fromhex("40010c01ffff0408000003009d0800000300009695980c00000fa40001770140")
SPS_HS = bytes.fromhex("4201010408000003009d08000003000096b001e020021c4d96566924caf01680800001f480002ee004")
PPS_HS = bytes.fromhex("4401c172b46240")
HS_MODE = "XAVC HS 4K 23.98p 4:2:2 10-bit (H.265)"


def hvcc(vps, sps, pps):
    """hvcC: 22-byte header (Main 4:2:2 10, level 5.0) + arrays of VPS, SPS, PPS."""
    header = bytes.fromhex("0104080000009d080000000096f000fcfefafa00000f")
    arrays = b"".join(bytes([0x80 | t]) + be16(1) + be16(len(n)) + n for t, n in ((32, vps), (33, sps), (34, pps)))
    return box("hvcC", header, bytes([3]), arrays)


def avcc(sps, pps):
    return box("avcC", bytes([1, sps[1], sps[2], sps[3], 0xFF, 0xE1]), be16(len(sps)), sps, bytes([1]),
               be16(len(pps)), pps)


def audio_trak(channels, chunk_offset):
    mdhd = full_box("mdhd", 0, 0, be32(0), be32(0), be32(48000), be32(48000), be32(0))
    hdlr = full_box("hdlr", 0, 0, zeros(4), s("soun"), zeros(12), s("Sound\0"))
    entry = box("twos", zeros(6), be16(1), zeros(8), be16(channels), be16(16), zeros(4), be32(48000 * 65536))
    stbl = box("stbl", full_box("stsd", 0, 0, be32(1), entry), full_box("stts", 0, 0, be32(1), be32(48000), be32(1)),
               full_box("stsz", 0, 0, be32(4), be32(48000)),
               full_box("stsc", 0, 0, be32(1), be32(1), be32(48000), be32(1)),
               full_box("stco", 0, 0, be32(1), be32(chunk_offset)))
    mdia = box("mdia", mdhd, hdlr, box("minf", full_box("smhd", 0, 0, zeros(4)), stbl))
    return box("trak", full_box("tkhd", 0, 7, zeros(20), zeros(8), zeros(8), zeros(36), be32(0), be32(0)), mdia)


def moov(width=1280, height=720, timescale=30000, delta=1000, frames=90, chunk_offset=48, tag="avc1", with_avcc=True,
         sps=SPS_720P, pps=PPS_720P, audio_channels=None, config=None):
    """Minimal moov with one video track. chunk_offset: offset of the data in mdat."""
    tkhd = full_box("tkhd", 0, 7, zeros(20), zeros(8), zeros(8), zeros(36), be32(width * 65536), be32(height * 65536))
    mdhd = full_box("mdhd", 0, 0, be32(0), be32(0), be32(timescale), be32(frames * delta), be32(0))
    hdlr = full_box("hdlr", 0, 0, zeros(4), s("vide"), zeros(12), s("Video\0"))
    entry_body = b"".join([zeros(6), be16(1), zeros(16), be16(width), be16(height), be32(0x480000), be32(0x480000),
                           be32(0), be16(1), zeros(32), be16(0x18), b"\xff\xff",
                           config if config is not None else avcc(sps, pps) if with_avcc else b""])
    stsd = full_box("stsd", 0, 0, be32(1), box(tag, entry_body))
    stts = full_box("stts", 0, 0, be32(1), be32(frames), be32(delta))
    stsz = full_box("stsz", 0, 0, be32(10), be32(frames))
    stsc = full_box("stsc", 0, 0, be32(1), be32(1), be32(frames), be32(1))
    stco = full_box("stco", 0, 0, be32(1), be32(chunk_offset))
    stbl = box("stbl", stsd, stts, stsz, stsc, stco)
    minf = box("minf", full_box("vmhd", 0, 1, zeros(8)), stbl)
    mdia = box("mdia", mdhd, hdlr, minf)
    mvhd = full_box("mvhd", 0, 0, be32(0), be32(0), be32(timescale), be32(frames * delta), zeros(80))
    traks = [box("trak", tkhd, mdia)]
    if audio_channels:
        traks.append(audio_trak(audio_channels, chunk_offset))
    return box("moov", mvhd, *traks)


FTYP_ISOM = box("ftyp", s("isom"), be32(512), s("isomiso2avc1mp41"))
FTYP_XAVC = box("ftyp", s("XAVC"), be32(0x01001FFF), s("XAVCmp42iso2"))


def rtmd_sample(size=1024, sps=None, pps=None, model=None, nals=None):
    """rtmd sample laid out like the A7S III: signature, KLV key at +28, elements tag(2) L(2) L+4(2) tag+1(2) NAL."""
    b = bytearray(size)
    b[0:4] = b"\x00\x1c\x01\x00"
    b[28:44] = bytes.fromhex("060e2b34025301010c02010101010000")
    o = 64

    def put(data, at):
        b[at:at + len(data)] = data

    for tag, nal in nals or ((0x0203, sps), (0x0303, pps)):
        if nal:
            put(be16(tag) + be16(len(nal)) + be16(len(nal) + 4) + be16(tag + 1) + nal, o)
            o += 8 + len(nal) + 4
    if model:
        t = s(model)
        put(b"\x81\x14" + be16(len(t) + 8) + t, o)
    return bytes(b)


def mdat64(largesize, *parts):
    """mdat with a 64-bit size (0 = to the end of the file, like the Lazaclip sample)."""
    return be32(1) + s("mdat") + be64(largesize) + b"".join(parts)


HS_RTMD_NALS = ((0x0103, VPS_HS), (0x0203, SPS_HS), (0x0303, PPS_HS))


def rsv_hs():
    """Sony .RSV like XAVC HS: rtmd with VPS/SPS/PPS, mdat with 64-bit size 0, no moov, no model in the file."""
    return FTYP_XAVC + mdat64(0, rtmd_sample(nals=HS_RTMD_NALS), rtmd_sample(), zeros(2048))


def mp4_hs(with_rtmd=True):
    """Complete XAVC HS-like MP4: hvc1 + hvcC, 24000/1001 timing, optional rtmd in mdat."""
    data = (rtmd_sample(nals=HS_RTMD_NALS) + rtmd_sample() if with_rtmd else b"") + zeros(1024)
    return FTYP_XAVC + box("mdat", data) + moov(width=3840, height=2160, timescale=24000, delta=1001, frames=48,
                                                chunk_offset=len(FTYP_XAVC) + 8, tag="hvc1",
                                                config=hvcc(VPS_HS, SPS_HS, PPS_HS))


def hevc_in_mdat():
    """No moov, no rtmd: length-prefixed HEVC VPS/SPS/PPS + IDR slice at the start of mdat (size 0)."""
    def nal(n):
        return be32(len(n)) + n
    idr = b"\x26\x01" + b"\x07" * 40
    return FTYP_ISOM + be32(0) + s("mdat") + nal(VPS_HS) + nal(SPS_HS) + nal(PPS_HS) + nal(idr) + nal(idr)


def big_nals(header, count=5, size=400 * 1000):
    """No moov, no rtmd: junk, then length-prefixed NALs larger than 320 KB (like 4K intra frames)."""
    nal = header + b"\x07" * size
    return FTYP_ISOM + be32(0) + s("mdat") + b"\xff" * 10 + (be32(len(nal)) + nal) * count


def sniff_reference(b, frm):
    """_sniff_nals without the candidate regexes: every position, exactly like the loops of the JS original."""
    R = rsv_inspect
    end = len(b)
    attempts = 0
    i = frm
    while i + 8 < end and attempts < R._MAX_SPS_ATTEMPTS:
        c = b[i + 4]
        if c in (0x67, 0x27, 0x47) or (c == 0x42 and b[i + 5] == 0x01):
            n = R._u32(b, i)
            if 4 <= n <= 1024 and i + 4 + n <= end:
                attempts += 1
                p = R._codec_info("hevc" if c == 0x42 else "h264", [], [b[i + 4:i + 4 + n]])
                if p and R._chain_length(b, i, c == 0x42, 2) >= 2:
                    return dict(p, source="sps")
        if b[i] == 0 and b[i + 1] == 0 and b[i + 2] == 1:
            h = b[i + 3]
            hevc = h == 0x42 and b[i + 4] == 0x01
            if hevc or h in (0x67, 0x27, 0x47):
                attempts += 1
                j = R._find(b, b"\x00\x00\x01", i + 4, min(end, i + 4 + 2048))
                if j < 0:
                    j = min(end, i + 4 + 1024)
                p = R._codec_info("hevc" if hevc else "h264", [], [b[i + 3:j]])
                if p:
                    return dict(p, source="annexb")
        i += 1
    for hevc in (False, True):
        types = R._chain_types(b, frm, hevc, 3)
        if len(types) >= 3 and R._has_irap(types, hevc):
            return {"codec": "hevc" if hevc else "h264", "width": None, "height": None, "fps": None, "source": "chain"}
    limit = min(end, frm + 1024 * 1024)
    for i in range(frm, limit - 6):
        if b[i] != 0:
            continue
        if R._chain_length(b, i, False, 4) >= 4:
            return {"codec": "h264", "width": None, "height": None, "fps": None, "source": "chain"}
        if R._chain_length(b, i, True, 4) >= 4:
            return {"codec": "hevc", "width": None, "height": None, "fps": None, "source": "chain"}
    return None


def rsv_4k():
    return FTYP_XAVC + mdat64(0, rtmd_sample(sps=SPS_FX3, pps=PPS_FX3), rtmd_sample(), zeros(2048))


def sony_mp4(audio_channels=None, rtmd_model=None):
    """Healthy camera-like MP4: rtmd with SPS/PPS in mdat, moov 4K 59.94p, optional audio."""
    data = rtmd_sample(sps=SPS_FX3, pps=PPS_FX3, model=rtmd_model) + rtmd_sample() + zeros(1024)
    off = len(FTYP_XAVC) + 8
    return FTYP_XAVC + box("mdat", data) + moov(width=3840, height=2160, timescale=60000, delta=1001, frames=180,
                                                chunk_offset=off, sps=SPS_FX3, pps=PPS_FX3,
                                                audio_channels=audio_channels)


def windows(data):
    """(head, tail, tail_start, size) exactly as read_windows() takes them from a file."""
    size = len(data)
    head = data[:min(size, WINDOW_BYTES)]
    tail, tail_start = None, size
    if size > WINDOW_BYTES:
        tail_start = max(WINDOW_BYTES, size - WINDOW_BYTES)
        tail = data[tail_start:]
    return head, tail, tail_start, size


def probe_bytes(data, name=None, model=None):
    """Like probe_path, on bytes in memory (never raises)."""
    try:
        return analyze_windows(*windows(data), name=name, model=model)
    except Exception:
        return rsv_inspect.empty_result()


DAMAGES = {"ok", "no_moov", "truncated", "unknown"}


def analyze_direct(test, data, name=None, model=None):
    """analyze_windows without the safety net: an exception must fail the test, not turn into "unknown"."""
    try:
        r = analyze_windows(data, None, len(data), len(data), name=name, model=model)
    except Exception as e:  # pragma: no cover - reported as a failure
        test.fail("analyze_windows raised %r" % (e,))
    test.assertIn(r["damage"], DAMAGES)
    test.assertIsInstance(r["sony"], dict)
    return r


class Timed(object):
    """Context manager: the block must finish within `limit` seconds."""

    def __init__(self, test, limit):
        self.test, self.limit = test, limit

    def __enter__(self):
        self.t = time.monotonic()
        return self

    def __exit__(self, *exc):
        if exc[0] is None:
            elapsed = time.monotonic() - self.t
            self.test.assertLess(elapsed, self.limit, "took %.1f s" % elapsed)
        return False


# ---------------------------------------------------------------- static checks


class StaticTest(unittest.TestCase):
    ALLOWED_IMPORTS = {"argparse", "json", "math", "os", "re", "stat", "struct", "sys"}
    BANNED_CALLS = {"eval", "exec", "compile", "__import__", "breakpoint", "input"}

    def setUp(self):
        with open(SRC, "r", encoding="utf-8") as f:
            self.code = f.read()
        self.tree = ast.parse(self.code)

    def test_only_allowed_stdlib_imports(self):  # W2: no network, no external processes
        found = set()
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                found.update(a.name.split(".")[0] for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                found.add((node.module or "").split(".")[0])
        self.assertLessEqual(found, self.ALLOWED_IMPORTS, "unexpected imports: %s" % (found - self.ALLOWED_IMPORTS))
        for banned in ("socket", "urllib", "http", "subprocess", "ssl", "ftplib", "smtplib", "asyncio", "ctypes",
                       "importlib", "pickle", "multiprocessing", "requests", "webbrowser", "shutil", "tempfile",
                       "pathlib", "io", "glob"):
            self.assertNotIn(banned, found)

    def test_no_dynamic_code_or_network_calls(self):
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, self.BANNED_CALLS, "line %d" % node.lineno)
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                self.assertNotIn(node.func.attr, {"system", "popen", "urlopen", "connect", "remove", "unlink",
                                                  "rmtree", "rename", "truncate", "write", "open_new"},
                                 "line %d" % node.lineno)

    def test_files_opened_read_only(self):  # W1
        opens = [n for n in ast.walk(self.tree)
                 if isinstance(n, ast.Call) and isinstance(n.func, ast.Name) and n.func.id == "open"]
        self.assertEqual(len(opens), 1)
        self.assertEqual(len(opens[0].args), 2)
        self.assertEqual(opens[0].keywords, [])
        mode = opens[0].args[1]
        self.assertIsInstance(mode, ast.Constant)
        self.assertEqual(mode.value, "rb")

    def test_nothing_written_moved_or_deleted(self):  # W1
        os_calls = {n.func.attr for n in ast.walk(self.tree)
                    if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                    and isinstance(n.func.value, ast.Name) and n.func.value.id == "os"}
        self.assertLessEqual(os_calls, {"stat", "listdir", "walk"}, os_calls)  # read-only; os.path.* is separate
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, {"remove", "unlink", "rename", "replace", "rmdir", "removedirs",
                                             "mkdir", "makedirs", "truncate", "chmod", "chown", "utime", "symlink",
                                             "link", "write", "writelines", "startfile", "system", "popen",
                                             "spawnl", "execv", "fdopen", "open"}, "line %d" % node.lineno)
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotIn(node.value, {"w", "wb", "a", "ab", "x", "xb", "w+", "wb+", "a+", "ab+", "r+",
                                              "rb+", "r+b"}, "file mode string at line %d" % node.lineno)

    def test_sources_are_ascii(self):
        for name in ("rsv_inspect.py", os.path.join("tests", "test_rsv_inspect.py"), os.path.join("tests", "__init__.py"),
                     "README.md", "pyproject.toml", "LICENSE", ".gitignore"):
            with open(os.path.join(ROOT, name), "rb") as f:
                data = f.read()
            bad = [i for i, c in enumerate(data) if c > 0x7F]
            self.assertEqual(bad, [], "%s: non-ASCII bytes at %s" % (name, bad[:5]))

    def test_python38_syntax(self):
        ast.parse(self.code, feature_version=(3, 8))

    def test_no_repair_code(self):
        # read-only checker: no function that repairs, builds or writes anything
        names = [n.name.lower() for n in ast.walk(self.tree) if isinstance(n, (ast.FunctionDef, ast.ClassDef))]
        for word in ("repair", "rebuild", "build_moov", "donor", "write", "fix"):
            self.assertEqual([n for n in names if word in n], [], word)


# ---------------------------------------------------------------- synthetic files


class SyntheticTest(unittest.TestCase):
    def test_healthy_mp4(self):
        data = box("mdat", zeros(64))
        r = probe_bytes(FTYP_ISOM + data + moov(chunk_offset=len(FTYP_ISOM) + 8))
        self.assertEqual(r["container"], "mp4")
        self.assertEqual(r["brand"], "isom")
        self.assertEqual(r["codec"], "h264")
        self.assertEqual(r["codec_tag"], "avc1")
        self.assertEqual((r["width"], r["height"]), (1280, 720))
        self.assertEqual(r["fps"], 30)
        self.assertEqual(r["duration_estimate_s"], 3)
        self.assertEqual(r["damage"], "ok")
        self.assertEqual(r["sony"], {"detected": False, "model": None, "model_name": None, "model_source": None,
                                     "mode": None, "recoverable_without_reference": None})

    def test_hvc1_without_hvcc(self):
        r = probe_bytes(FTYP_ISOM + box("mdat", zeros(16)) + moov(tag="hvc1", with_avcc=False, chunk_offset=36))
        self.assertEqual(r["codec"], "hevc")
        self.assertEqual(r["width"], 1280)
        self.assertEqual(r["damage"], "ok")

    def test_moov_cut(self):
        f = FTYP_ISOM + box("mdat", zeros(64)) + moov(chunk_offset=40)
        r = probe_bytes(f[:-30])
        self.assertEqual(r["damage"], "truncated")
        self.assertEqual(r["codec"], "h264")
        self.assertIsNone(r["duration_estimate_s"])

    def test_faststart_mdat_cut(self):
        f = FTYP_ISOM + moov(chunk_offset=1000) + box("mdat", zeros(5000))
        self.assertEqual(probe_bytes(f[:-2000])["damage"], "truncated")

    def test_chunk_offset_past_eof(self):
        f = FTYP_ISOM + moov(chunk_offset=10 ** 9) + box("mdat", zeros(64))
        self.assertEqual(probe_bytes(f)["damage"], "truncated")

    def test_no_moov_mdat_size_zero_sps_in_mdat(self):
        def nal(n):
            return be32(len(n)) + n
        idr = b"\x65" + b"\x07" * 40
        f = FTYP_ISOM + be32(0) + s("mdat") + nal(SPS_720P) + nal(PPS_720P) + nal(idr) + nal(idr)
        r = probe_bytes(f)
        self.assertEqual(r["damage"], "no_moov")
        self.assertEqual(r["codec"], "h264")
        self.assertEqual((r["width"], r["height"], r["fps"]), (1280, 720, 30))
        self.assertIsNone(r["duration_estimate_s"])

    def test_largesize_past_eof(self):
        f = FTYP_ISOM + mdat64(10 ** 7, zeros(1000))
        self.assertEqual(probe_bytes(f)["damage"], "truncated")
        self.assertEqual(probe_bytes(f, name="C0001.RSV")["damage"], "no_moov")
        self.assertEqual(probe_bytes(f, name="c0001.rsv")["damage"], "no_moov")

    def test_sony_rsv_fx3(self):
        s1 = rtmd_sample(sps=SPS_FX3, pps=PPS_FX3, model="ILME-FX3 1234567")
        r = probe_bytes(FTYP_XAVC + mdat64(0, s1, rtmd_sample(), zeros(4096)))
        self.assertEqual(r["brand"], "XAVC")
        self.assertEqual(r["damage"], "no_moov")
        self.assertEqual(r["codec"], "h264")
        self.assertEqual((r["width"], r["height"], r["fps"]), (3840, 2160, 59.94))
        sony = r["sony"]
        self.assertTrue(sony["detected"])
        self.assertEqual((sony["model"], sony["model_name"], sony["model_source"]), ("ILME-FX3", "FX3", "file"))
        self.assertEqual(sony["mode"], "XAVC S 4K 59.94p 4:2:0 8-bit (H.264), 2-ch audio")
        # the FX3 mode is confirmed only with 2-channel audio, and a .RSV without moov does not say how many
        self.assertIsNone(sony["recoverable_without_reference"])

    # --- declared model

    def test_unknown_model_without_declaration(self):
        r = probe_bytes(rsv_4k())
        self.assertIsNone(r["sony"]["model"])
        self.assertIsNone(r["sony"]["model_source"])
        self.assertEqual(r["sony"]["mode"], "XAVC S 4K 59.94p 4:2:0 8-bit (H.264)")
        self.assertIsNone(r["sony"]["recoverable_without_reference"])

    def test_declared_a7s3(self):
        for m in ("A7S III", "a7s iii", "ILCE-7SM3", "  a7s   iii "):
            r = probe_bytes(rsv_4k(), model=m)
            self.assertEqual(r["sony"]["model"], "ILCE-7SM3", m)
            self.assertEqual(r["sony"]["model_source"], "declared")
            self.assertIs(r["sony"]["recoverable_without_reference"], True, m)

    def test_declared_fx3_needs_audio(self):
        r = probe_bytes(sony_mp4(audio_channels=2), model="FX3")
        self.assertEqual(r["damage"], "ok")
        self.assertEqual(r["sony"]["model"], "ILME-FX3")
        self.assertIs(r["sony"]["recoverable_without_reference"], True)
        self.assertIsNone(probe_bytes(sony_mp4(audio_channels=4), model="FX3")["sony"]["recoverable_without_reference"])
        self.assertIsNone(probe_bytes(sony_mp4(), model="FX3")["sony"]["recoverable_without_reference"])
        self.assertIsNone(probe_bytes(rsv_4k(), model="FX3")["sony"]["recoverable_without_reference"])

    def test_declared_unlisted_or_unknown(self):
        r = probe_bytes(rsv_4k(), model="A7 IV")
        self.assertEqual(r["sony"]["model"], "ILCE-7M4")
        self.assertIsNone(r["sony"]["mode"])
        self.assertIsNone(r["sony"]["recoverable_without_reference"])
        r = probe_bytes(rsv_4k(), model="<script>")
        self.assertIsNone(r["sony"]["model"])
        self.assertIsNone(r["sony"]["recoverable_without_reference"])

    def test_file_model_wins(self):
        r = probe_bytes(sony_mp4(audio_channels=2, rtmd_model="ILME-FX3 1"), model="A7S III")
        self.assertEqual(r["sony"]["model"], "ILME-FX3")
        self.assertEqual(r["sony"]["model_source"], "file")
        self.assertIs(r["sony"]["recoverable_without_reference"], True)

    def test_rtmd_without_parameters_is_false(self):
        r = probe_bytes(FTYP_XAVC + mdat64(0, rtmd_sample(), rtmd_sample(), zeros(2048)))
        self.assertEqual(r["damage"], "no_moov")
        self.assertTrue(r["sony"]["detected"])
        self.assertIs(r["sony"]["recoverable_without_reference"], False)

    def test_unlisted_model_in_file(self):
        s1 = rtmd_sample(sps=SPS_FX3, pps=PPS_FX3, model="ILCE-7M4 1")
        r = probe_bytes(FTYP_XAVC + mdat64(0, s1, rtmd_sample()))
        self.assertEqual(r["sony"]["model"], "ILCE-7M4")
        self.assertIsNone(r["sony"]["mode"])
        self.assertIsNone(r["sony"]["recoverable_without_reference"])

    def test_zeros_and_html_named_rsv(self):
        with Timed(self, 10):
            for data in (zeros(64 * 1024), b"<!DOCTYPE html><html><body>Quota exceeded</body></html>"):
                r = probe_bytes(data, name="C0001.RSV")
                self.assertEqual(r["damage"], "unknown")
                self.assertIsNone(r["codec"])

    def test_html_page(self):
        r = probe_bytes(b"<!DOCTYPE html><html><head><title>Quota exceeded</title></head></html>")
        self.assertEqual(r["container"], "unknown")
        self.assertEqual(r["damage"], "unknown")
        self.assertIsNone(r["codec"])

    def test_empty_and_tiny(self):
        self.assertEqual(analyze_direct(self, b"")["damage"], "unknown")
        self.assertEqual(analyze_direct(self, b"\x01\x02\x03")["damage"], "unknown")

    def test_confirmed_modes_list(self):
        models = sorted({m for mode in CONFIRMED_NO_REFERENCE_MODES for m in mode["models"]})
        self.assertEqual(models, ["ILCE-7SM3", "ILME-FX3"])
        self.assertEqual(sum(1 for m in CONFIRMED_NO_REFERENCE_MODES if "ILME-FX3" in m["models"]), 1)
        self.assertEqual([m["id"] for m in CONFIRMED_NO_REFERENCE_MODES],
                         ["a7s3-xavcs-420-8bit", "a7s3-xavcs-422-10bit", "a7s3-xavcsi-intra", "a7s3-xavchs-hevc",
                          "fx3-xavcs-420-8bit"])

    def test_normalize_model(self):
        self.assertEqual(normalize_model("FX3"), "ILME-FX3")
        self.assertEqual(normalize_model("ilme-fx30"), "ILME-FX30")
        self.assertEqual(normalize_model("ZV-E1"), "ZV-E1")
        self.assertIsNone(normalize_model("Canon R5"))
        self.assertIsNone(normalize_model(""))
        self.assertIsNone(normalize_model(None))
        self.assertEqual(normalize_model("ILCE-7SM3\n"), "ILCE-7SM3")  # trimmed like JS String.trim()
        self.assertFalse(rsv_inspect._valid_model("ILCE-7SM3\n"))  # full match, not Python's "$ before newline"
        self.assertIsNone(normalize_model("X" * 41))

    def test_codec_from_short_nal_chain_without_sps(self):
        # start of mdat: SEI + IDR + one more NAL is enough for "h264" (3 NALs); two NALs are not
        def nal(n):
            return be32(len(n)) + n
        sei, idr, slice_ = b"\x06" + b"\x05" * 20, b"\x65" + b"\x07" * 30, b"\x41" + b"\x09" * 30
        r = probe_bytes(FTYP_ISOM + be32(0) + b"mdat" + nal(sei) + nal(idr) + nal(slice_) + b"\xff" * 64)
        self.assertEqual((r["damage"], r["codec"], r["width"]), ("no_moov", "h264", None))
        r = probe_bytes(FTYP_ISOM + be32(0) + b"mdat" + nal(sei) + nal(idr) + b"\xff" * 64)
        self.assertEqual((r["damage"], r["codec"]), ("no_moov", None))

    def test_round_like_js_math_round(self):
        # Math.round: ties go towards +infinity (Python's round() would give 12, 0 and -2... differently)
        self.assertEqual(rsv_inspect._round(12.5, 0), 13)
        self.assertEqual(rsv_inspect._round(0.5, 0), 1)
        self.assertEqual(rsv_inspect._round(-2.5, 0), -2)
        self.assertEqual(rsv_inspect._round(30000 / 1001), 29.97)
        self.assertIsInstance(rsv_inspect._round(25.0), int)
        self.assertIsNone(rsv_inspect._round(float("inf")))

    def test_hevc_xavc_hs_rsv_from_rtmd(self):
        r = probe_bytes(rsv_hs(), name="C0001.RSV")
        self.assertEqual(r["damage"], "no_moov")
        self.assertEqual((r["codec"], r["width"], r["height"], r["fps"]), ("hevc", 3840, 2160, 23.976))
        self.assertEqual(r["sony"]["mode"], HS_MODE)
        self.assertIsNone(r["sony"]["recoverable_without_reference"])  # model unknown
        r = probe_bytes(rsv_hs(), model="A7S III")
        self.assertEqual(r["sony"]["model"], "ILCE-7SM3")
        self.assertIs(r["sony"]["recoverable_without_reference"], True)
        r = probe_bytes(rsv_hs(), model="FX3")  # the HS mode is listed for the A7S III only
        self.assertIsNone(r["sony"]["mode"])
        self.assertIsNone(r["sony"]["recoverable_without_reference"])

    def test_hevc_xavc_hs_mp4_from_hvcc(self):
        r = probe_bytes(mp4_hs(), model="A7S III")
        self.assertEqual(r["damage"], "ok")
        self.assertEqual((r["codec"], r["codec_tag"], r["width"], r["height"], r["fps"]),
                         ("hevc", "hvc1", 3840, 2160, 23.976))
        self.assertEqual(r["duration_estimate_s"], 2.002)
        self.assertEqual(r["sony"]["mode"], HS_MODE)
        self.assertIs(r["sony"]["recoverable_without_reference"], True)
        # without rtmd: chroma format and bit depth come from hvcC alone; true still needs the settings in rtmd
        r = probe_bytes(mp4_hs(with_rtmd=False), model="A7S III")
        self.assertEqual(r["sony"]["mode"], HS_MODE)
        self.assertIsNone(r["sony"]["recoverable_without_reference"])

    def test_nals_larger_than_320kb(self):
        r = probe_bytes(big_nals(b"\x41"))
        self.assertEqual((r["damage"], r["codec"], r["width"]), ("no_moov", "h264", None))
        r = probe_bytes(big_nals(b"\x26\x01"))  # HEVC IDR_W_RADL (not a valid H.264 header)
        self.assertEqual((r["damage"], r["codec"], r["width"]), ("no_moov", "hevc", None))
        r = probe_bytes(big_nals(b"\x41", count=5, size=1000 * 1000))  # ~1 MB per NAL, like 4K intra frames
        self.assertEqual(r["codec"], "h264")
        # a chain that does not fit in the 4 MB window cannot be confirmed (same as the JS original)
        self.assertIsNone(probe_bytes(big_nals(b"\x41", count=3, size=5 * 1000 * 1000))["codec"])

    def test_sniff_filters_match_reference_scan(self):
        # the candidate regexes only skip positions where the JS loops do nothing
        rnd = random.Random(7)
        alphabet = b"\x00\x00\x00\x00\x01\x02\x03\x04\x05\x06\x07\x26\x27\x40\x41\x42\x44\x47\x65\x67\x80\xff"
        pieces = [SPS_720P, PPS_720P, SPS_FX3, VPS_HS, SPS_HS, PPS_HS, b"\x00\x00\x01", b"\x00\x00\x00\x02"]
        for it in range(300):
            b = bytearray(rnd.choice(alphabet) for _ in range(rnd.randrange(16, 3000)))
            for _ in range(rnd.randrange(6)):
                piece = rnd.choice(pieces)
                at = rnd.randrange(len(b))
                if rnd.random() < 0.5:
                    piece = be32(len(piece)) + piece if rnd.random() < 0.7 else be32(rnd.randrange(2, 1 << 20)) + piece
                b[at:at + len(piece)] = piece
            b = bytes(b)
            frm = rnd.randrange(min(16, len(b)))
            self.assertEqual(rsv_inspect._sniff_nals(b, frm), sniff_reference(b, frm), "iteration %d" % it)
        for b in (big_nals(b"\x41"), big_nals(b"\x26\x01"), hevc_in_mdat()):
            self.assertEqual(rsv_inspect._sniff_nals(b, 48 if b.startswith(FTYP_ISOM) else 0), sniff_reference(b, 48))

    def test_hevc_sps_in_mdat_without_rtmd(self):
        r = probe_bytes(hevc_in_mdat())
        self.assertEqual((r["damage"], r["codec"], r["width"], r["height"]), ("no_moov", "hevc", 3840, 2160))
        self.assertIsNone(r["fps"])  # the VPS is not used on this path

    def test_hevc_parameter_set_parsers(self):
        h = rsv_inspect._hevc_from_hvcc(hvcc(VPS_HS, SPS_HS, PPS_HS)[8:])
        self.assertEqual((h["vps"], h["sps"]), ([VPS_HS], [SPS_HS]))
        p = rsv_inspect._parse_hevc_sps(SPS_HS)
        self.assertEqual((p["width"], p["height"], p["chroma_format"], p["bit_depth"]), (3840, 2160, 2, 10))
        self.assertAlmostEqual(rsv_inspect._hevc_vps_fps(VPS_HS), 24000 / 1001)
        self.assertIsNone(rsv_inspect._hevc_vps_fps(VPS_HS[:12]))

    def test_model_with_surrogates(self):
        # a command-line argument with undecodable bytes on Linux arrives with lone surrogates
        self.assertIsNone(normalize_model("FX3" + chr(0xDCFF)))
        self.assertIsNone(normalize_model(chr(0xD800) * 50))

    def test_gap_moov_found_in_tail(self):
        size = 12 * 1024 * 1024
        m = moov(chunk_offset=100)
        first = 5 * 1024 * 1024
        second = size - len(FTYP_ISOM) - first - len(m)
        parts = FTYP_ISOM + be32(first) + s("mdat") + zeros(first - 8) + be32(second) + s("mdat") + zeros(second - 8)
        r1 = probe_bytes(parts + m)
        self.assertEqual(r1["damage"], "ok")
        self.assertEqual(r1["width"], 1280)
        r2 = probe_bytes(parts + box("free", zeros(len(m) - 8)))
        self.assertEqual(r2["damage"], "unknown")


# ---------------------------------------------------------------- hostile data and fuzz


class HostileTest(unittest.TestCase):
    def test_deep_nesting(self):
        depth = 10000
        nest = bytearray(depth * 8)
        for k in range(depth):
            nest[k * 8:k * 8 + 8] = be32((depth - k) * 8) + b"trak"
        with Timed(self, 10):
            r = analyze_direct(self, FTYP_ISOM + box("mdat", zeros(16)) + box("moov", bytes(nest)))
        self.assertNotEqual(r["damage"], "ok")

    def test_empty_or_garbage_moov(self):
        junk = b"\xff" * 512
        for m in (box("moov"), box("moov", junk), box("moov", box("trak"), box("free", zeros(16)))):
            r = analyze_direct(self, FTYP_ISOM + box("mdat", zeros(16)) + m)
            self.assertEqual(r["damage"], "unknown")

    def test_many_device_tags(self):
        junk = b"<Device " * 16384
        with Timed(self, 10):
            r = probe_bytes(FTYP_XAVC + box("mdat", zeros(64)) + box("free", junk))
            self.assertIsNone(r["sony"]["model"])
            big = probe_bytes(FTYP_ISOM + box("mdat", zeros(6 * 1024 * 1024)) + box("free", junk))
            self.assertIn(big["damage"], DAMAGES)

    def test_tail_full_of_tiny_moov_boxes(self):
        size = 12 * 1024 * 1024
        unit = be32(8) + b"moov"
        tail = bytearray(unit * (4 * 1024 * 1024 // 8))
        tail[-4096:] = b"\xff" * 4096
        first = 5 * 1024 * 1024
        pad = zeros(size - len(FTYP_ISOM) - 8 - len(tail))
        with Timed(self, 10):
            r = probe_bytes(FTYP_ISOM + be32(first) + b"mdat" + pad + bytes(tail))
            self.assertEqual(r["damage"], "unknown")
            r2 = probe_bytes(FTYP_ISOM + be32(first) + b"mdat" + pad + unit * (4 * 1024 * 1024 // 8))
            self.assertIn(r2["damage"], DAMAGES)

    def test_rtmd_with_thousands_of_sps(self):
        size = 256 * 1024
        s1 = bytearray(rtmd_sample(size=size))
        o, k = 64, 0
        while o + 40 < size:
            nal = b"\x67\x64\x00\x34" + be32(k) + zeros(8)
            el = be16(0x0203) + be16(len(nal)) + be16(len(nal) + 4) + be16(0x0204) + nal
            s1[o:o + len(el)] = el
            o += 8 + len(nal)
            k += 1
        with Timed(self, 10):
            r = probe_bytes(FTYP_XAVC + mdat64(0, bytes(s1), rtmd_sample(size=size)))
        self.assertIn(r["damage"], DAMAGES)

    def test_4mb_of_sps_header_bytes(self):
        with Timed(self, 5):
            r = probe_bytes(FTYP_ISOM + be32(0) + b"mdat" + b"\x67" * (4 * 1024 * 1024))
        self.assertIn(r["damage"], DAMAGES)

    def test_sps_every_8_bytes(self):
        unit = be32(4) + b"\x67\xff\xff\xff"
        with Timed(self, 10):
            r = probe_bytes(FTYP_ISOM + be32(0) + b"mdat" + unit * (4 * 1024 * 1024 // 8))
        self.assertIn(r["damage"], DAMAGES)

    def test_fuzz(self):
        rnd = random.Random(20261210)
        bases = [
            FTYP_ISOM + box("mdat", zeros(64)) + moov(chunk_offset=36),
            FTYP_ISOM + moov(chunk_offset=600) + box("mdat", zeros(256)),
            sony_mp4(audio_channels=2, rtmd_model="ILME-FX3 1"),
            rsv_4k(),
            rsv_hs(),
            mp4_hs(),
        ]
        with Timed(self, 60):
            for it in range(400):
                b = bytearray(bases[it % len(bases)][:1 + rnd.randrange(len(bases[it % len(bases)]))])
                for _ in range(1 + rnd.randrange(8)):
                    b[rnd.randrange(len(b))] = rnd.randrange(256)
                analyze_direct(self, bytes(b), name="x.mp4" if it % 3 else "x.RSV",
                               model=None if it % 5 else "FX3")


# ---------------------------------------------------------------- files on disk


class CountingFile(object):
    """File proxy that records every read and refuses anything but seek/read."""

    def __init__(self, f, log):
        self._f = f
        self._log = log

    def seek(self, off, whence=0):
        return self._f.seek(off, whence)

    def read(self, n=-1):
        if n is None or n < 0:
            raise AssertionError("read() of the whole file")
        pos = self._f.tell()
        data = self._f.read(n)
        self._log.append((pos, pos + len(data)))
        return data

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self._f.close()
        return False

    def __getattr__(self, name):
        raise AssertionError("unexpected file method %s" % name)


class FileTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rsv-inspect-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_only_two_reads_of_at_most_4mb(self):
        size = 20 * 1024 * 1024
        m = moov(chunk_offset=100)
        path = os.path.join(self.tmp, "big.mp4")
        with open(path, "wb") as f:  # sparse: only the header and the moov are written
            f.write(FTYP_ISOM + be32(size - len(FTYP_ISOM) - len(m)) + b"mdat")
            f.seek(size - len(m))
            f.write(m)
        self.assertEqual(os.path.getsize(path), size)
        log = []
        real_open = open

        def fake_open(p, mode="r", *a, **kw):
            self.assertEqual(mode, "rb")
            return CountingFile(real_open(p, mode, *a, **kw), log)

        with mock.patch.object(rsv_inspect, "open", fake_open, create=True):
            r = probe_path(path)
        self.assertEqual(r["damage"], "ok")
        self.assertEqual(r["codec"], "h264")
        self.assertEqual(log, [(0, WINDOW_BYTES), (size - WINDOW_BYTES, size)])
        for a, b in log:
            self.assertLessEqual(b - a, WINDOW_BYTES)

    def test_small_file_single_read(self):
        path = os.path.join(self.tmp, "small.mp4")
        with open(path, "wb") as f:
            f.write(FTYP_ISOM + box("mdat", zeros(64)) + moov(chunk_offset=len(FTYP_ISOM) + 8))
        log = []
        real_open = open
        with mock.patch.object(rsv_inspect, "open", lambda p, m="r": CountingFile(real_open(p, m), log), create=True):
            self.assertEqual(probe_path(path)["damage"], "ok")
        self.assertEqual(len(log), 1)

    def test_probe_path_never_raises(self):
        self.assertEqual(probe_path(os.path.join(self.tmp, "missing.RSV"))["damage"], "unknown")
        self.assertEqual(probe_path(self.tmp)["damage"], "unknown")
        with mock.patch.object(rsv_inspect, "analyze_windows", side_effect=RuntimeError("boom")):
            path = os.path.join(self.tmp, "x.mp4")
            with open(path, "wb") as f:
                f.write(b"x" * 100)
            self.assertEqual(probe_path(path), rsv_inspect.empty_result())

    @unittest.skipUnless(SAMPLE, "RSV_INSPECT_SAMPLE not set")
    def test_sample_file(self):
        with open(SAMPLE, "rb") as f:
            self.assertEqual(hashlib.sha256(f.read()).hexdigest(), SAMPLE_SHA256)
        self.assertEqual(probe_path(SAMPLE), SAMPLE_EXPECTED)
        r = probe_path(SAMPLE, model="A7S III")
        self.assertEqual(r["sony"]["model"], "ILCE-7SM3")
        self.assertIsNone(r["sony"]["mode"])  # 1080p25 is not a confirmed mode
        self.assertIsNone(r["sony"]["recoverable_without_reference"])

    @unittest.skipUnless(SAMPLE, "RSV_INSPECT_SAMPLE not set")
    def test_sample_file_cli(self):
        code, out, _ = run_cli(SAMPLE, "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out), [{"file": os.path.basename(SAMPLE), "size_bytes": os.path.getsize(SAMPLE),
                                            "result": SAMPLE_EXPECTED}])


# ---------------------------------------------------------------- CLI


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = rsv_inspect.main(list(argv))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


# Expected result for rsv_4k(): Sony .RSV without moov, FX3-style SPS (4K 59.94p 4:2:0 8-bit), no model in the file.
RSV_4K_EXPECTED = {
    "container": "mp4", "brand": "XAVC", "codec": "h264", "codec_tag": None, "width": 3840, "height": 2160,
    "fps": 59.94, "duration_estimate_s": None, "damage": "no_moov",
    "sony": {"detected": True, "model": None, "model_name": None, "model_source": None,
             "mode": "XAVC S 4K 59.94p 4:2:0 8-bit (H.264)", "recoverable_without_reference": None},
}


class CliTest(unittest.TestCase):
    def setUp(self):
        # a directory name that must never show up in the output (W3: file names only, no paths)
        self.tmp = tempfile.mkdtemp(prefix="rsv-inspect-cli-SECRETUSER-")
        self.card = os.path.join(self.tmp, "CARD1")
        os.mkdir(self.card)
        self.healthy = self.write("C0001.MP4", FTYP_ISOM + box("mdat", zeros(64)) + moov(chunk_offset=len(FTYP_ISOM) + 8))
        self.rsv = self.write("C0002.RSV", rsv_4k())
        self.rsv_lower = self.write("c0003.rsv", rsv_4k())
        os.mkdir(os.path.join(self.card, "sub"))
        self.nested = self.write(os.path.join("sub", "C0004.RSV"), rsv_4k())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def write(self, name, data):
        path = os.path.join(self.card, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def assertNoPath(self, *texts):
        for t in texts:
            self.assertNotIn("SECRETUSER", t)
            self.assertNotIn(self.tmp, t)

    def test_c1_c2_wording(self):
        self.assertEqual(LAZACLIP_LINE, C1)
        self.assertEqual(VERDICT_TEXT, C2)

    def test_text_damaged_file(self):
        code, out, err = run_cli(self.rsv)
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("C0002.RSV\n"))
        self.assertIn("3840x2160", out)
        self.assertIn("59.94 fps", out)
        self.assertIn("interrupted recording: the index (moov) is missing; the video data is usually still on the card",
                      out)
        self.assertIn("Verdict:     " + C2[None] + "\n", out)
        self.assertTrue(out.endswith("\n\n" + C1 + "\n"))
        self.assertEqual(out.count("rsv.aphexcoding.tech"), 1)
        self.assertEqual(err, "")
        self.assertNoPath(out, err)

    def test_lazaclip_line_once_for_several_damaged_files(self):
        code, out, _ = run_cli(self.rsv, self.rsv_lower, self.healthy)
        self.assertEqual(code, 0)
        self.assertEqual(out.count(C1), 1)
        self.assertTrue(out.endswith(C1 + "\n"))

    def test_truncated_file_gets_lazaclip_line(self):
        cut = self.write("C0009.MP4", FTYP_ISOM + mdat64(10 ** 7, zeros(1000)))
        code, out, _ = run_cli(cut)
        self.assertIn("Status:      truncated", out)
        self.assertTrue(out.endswith(C1 + "\n"))

    def test_text_healthy_file_has_no_lazaclip_line(self):
        code, out, _ = run_cli(self.healthy)
        self.assertEqual(code, 0)
        self.assertIn("file looks complete", out)
        self.assertIn("Sony:        not detected", out)
        self.assertNotIn("aphexcoding", out)
        self.assertNotIn("Lazaclip", out)

    def test_json(self):
        code, out, err = run_cli(self.rsv, self.healthy, "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual([e["file"] for e in data], ["C0002.RSV", "C0001.MP4"])
        self.assertEqual(data[0]["result"], RSV_4K_EXPECTED)
        self.assertEqual(data[0]["size_bytes"], len(rsv_4k()))
        self.assertEqual(data[1]["result"]["damage"], "ok")
        self.assertNotIn("aphexcoding", out)
        self.assertNotIn("Lazaclip", out)
        self.assertNoPath(out, err)

    def test_verdicts_true_false_null(self):
        code, out, _ = run_cli(self.rsv_lower, "--model", "A7S III")
        self.assertEqual(code, 0)
        self.assertIn("A7S III (ILCE-7SM3), declared with --model", out)
        self.assertIn("Verdict:     " + C2[True] + "\n", out)
        no_params = self.write("C0005.RSV", FTYP_XAVC + mdat64(0, rtmd_sample(), rtmd_sample(), zeros(2048)))
        code, out, _ = run_cli(no_params)
        self.assertIn("Verdict:     " + C2[False] + "\n", out)
        code, out, _ = run_cli(self.rsv)
        self.assertIn("Verdict:     " + C2[None] + "\n", out)

    def test_no_serial_number_or_gps_in_output(self):
        xml = (b'<?xml version="1.0" encoding="UTF-8"?><NonRealTimeMeta><Device manufacturer="Sony" '
               b'modelName="ILME-FX3" serialNo="5550123"/><AcquisitionRecord><Group name="ExifGPS">'
               b'<Item name="LatitudeRef" value="N"/><Item name="Latitude" value="52/1 13/1 4699/100"/>'
               b'</Group></AcquisitionRecord></NonRealTimeMeta>')
        f = self.write("C0006.MP4", sony_mp4(audio_channels=2, rtmd_model="ILME-FX3 5550123") + box("free", xml))
        for argv in ((f,), (f, "--json")):
            code, out, err = run_cli(*argv)
            self.assertEqual(code, 0)
            self.assertIn("ILME-FX3", out)
            for secret in ("5550123", "4699", "Latitude", "GPS", "serial"):
                self.assertNotIn(secret, out + err)
            self.assertNoPath(out, err)

    def test_bad_model_is_argument_error(self):
        code, _, err = run_cli(self.rsv, "--model", "Canon R5")
        self.assertEqual(code, 2)
        self.assertIn("unknown camera model", err)

    def test_directory(self):
        code, out, err = run_cli(self.card, "--json")
        self.assertEqual(code, 0)
        self.assertEqual([e["file"] for e in json.loads(out)], ["CARD1/C0002.RSV", "CARD1/c0003.rsv"])
        code, out, err = run_cli(self.card, "--json", "--recursive")
        self.assertEqual([e["file"] for e in json.loads(out)],
                         ["CARD1/C0002.RSV", "CARD1/c0003.rsv", "CARD1/sub/C0004.RSV"])
        self.assertNoPath(out, err)
        code, out, err = run_cli(self.card)
        self.assertTrue(out.startswith("CARD1/C0002.RSV\n"))
        self.assertNoPath(out, err)

    def test_dot_and_dotdot_arguments(self):
        deep = os.path.join(self.card, "sub", "deep")
        os.mkdir(deep)
        cwd = os.getcwd()
        try:
            results = {}
            for where, arg in ((self.card, "."), (os.path.join(self.card, "sub"), ".."), (deep, os.path.join("..", ".."))):
                os.chdir(where)
                code, out, err = run_cli(arg, "--json", "--recursive")
                self.assertEqual(code, 0, err)
                results[arg] = [e["file"] for e in json.loads(out)]
                self.assertNoPath(out, err)
                self.assertNotIn("..", out)
        finally:
            os.chdir(cwd)
        expected = ["CARD1/C0002.RSV", "CARD1/c0003.rsv", "CARD1/sub/C0004.RSV"]
        self.assertEqual(results, {".": expected, "..": expected, os.path.join("..", ".."): expected})

    def test_unreadable_directory(self):
        with mock.patch.object(rsv_inspect.os, "listdir", side_effect=PermissionError(13, "Permission denied",
                                                                                     self.card)):
            code, out, err = run_cli(self.card, self.healthy)
        self.assertEqual(code, 2)
        self.assertIn("cannot read directory CARD1: Permission denied", err)
        self.assertNotIn("no .RSV files", err)
        self.assertIn("file looks complete", out)  # the other argument is still checked
        self.assertNoPath(out, err)

    @unittest.skipIf(os.name == "nt" or (hasattr(os, "geteuid") and os.geteuid() == 0), "needs POSIX permissions")
    def test_unreadable_subdirectory_recursive(self):
        locked = os.path.join(self.card, "locked")
        os.mkdir(locked)
        os.chmod(locked, 0)
        try:
            code, out, err = run_cli(self.card, "--recursive", "--json")
            code2, out2, err2 = run_cli(locked)
        finally:
            os.chmod(locked, 0o700)
        self.assertEqual(code, 2)
        self.assertIn("cannot read directory CARD1/locked: Permission denied", err)
        self.assertEqual(len(json.loads(out)), 3)  # the readable files are still checked
        self.assertEqual(code2, 2)
        self.assertIn("cannot read directory locked: Permission denied", err2)
        self.assertNoPath(out, err, out2, err2)

    def test_console_that_cannot_encode_the_file_name(self):
        name = "nagranie_" + chr(0x15B) + "lub.RSV"  # not representable in cp1252
        path = self.write(name, rsv_4k())
        env = dict(os.environ, PYTHONIOENCODING="cp1252")
        for extra in ([], ["--json"]):
            p = subprocess.run([sys.executable, SRC, path] + extra, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=env, timeout=60)
            self.assertEqual(p.returncode, 0, p.stderr)
            self.assertEqual(p.stderr, b"")
            out = p.stdout.decode("cp1252")
            if extra:
                self.assertEqual(json.loads(out)[0]["file"], name)
            else:
                self.assertTrue(out.startswith("nagranie_?lub.RSV"))
                self.assertIn(C1, out)

    def test_model_with_surrogates_is_argument_error(self):
        code, _, err = run_cli(self.rsv, "--model", "FX3" + chr(0xDCFF))
        self.assertEqual(code, 2)
        self.assertIn("unknown camera model", err)

    def test_hevc_verdict_true(self):
        hs = self.write("C0007.RSV", rsv_hs())
        code, out, _ = run_cli(hs, "--model", "A7S III")
        self.assertEqual(code, 0)
        self.assertIn("Codec:       hevc", out)
        self.assertIn("Sony mode:   " + HS_MODE, out)
        self.assertIn("Verdict:     " + C2[True] + "\n", out)

    def test_empty_directory_note(self):
        empty = os.path.join(self.tmp, "empty")
        os.mkdir(empty)
        code, out, err = run_cli(empty)
        self.assertEqual(code, 0)
        self.assertEqual(out, "")
        self.assertIn("no .RSV files in empty", err)
        self.assertNoPath(out, err)

    def test_missing_file_exit_2_others_still_checked(self):
        code, out, err = run_cli(os.path.join(self.tmp, "nope.RSV"), self.healthy)
        self.assertEqual(code, 2)
        self.assertIn("nope.RSV: no such file", err)
        self.assertIn("file looks complete", out)
        self.assertNoPath(out, err)

    def test_unreadable_file_exit_2(self):
        with mock.patch.object(rsv_inspect, "read_windows", side_effect=PermissionError(13, "Permission denied")):
            code, out, err = run_cli(self.healthy, "--json")
        self.assertEqual(code, 2)
        self.assertIn("cannot read C0001.MP4: Permission denied", err)
        self.assertEqual(json.loads(out), [{"file": "C0001.MP4", "error": "cannot read file"}])
        self.assertNoPath(out, err)

    def test_no_arguments_exit_2(self):
        code, _, err = run_cli()
        self.assertEqual(code, 2)
        self.assertIn("usage", err)

    def test_script_entry_point(self):
        p = subprocess.run([sys.executable, SRC, self.rsv, "--json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                           timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.assertEqual(json.loads(p.stdout.decode("utf-8"))[0]["result"], RSV_4K_EXPECTED)


# ---------------------------------------------------------------- JS vs Python (only where the JS original exists)

NODE = shutil.which("node")

JS_RUNNER = r"""
import { openSync, readSync, fstatSync, closeSync, readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
const [modPath, jobsPath] = process.argv.slice(2);
const { analyzeWindows, WINDOW_BYTES } = await import(pathToFileURL(modPath).href);
const out = [];
for (const j of JSON.parse(readFileSync(jobsPath, "utf8"))) {
  const fd = openSync(j.path, "r");
  const size = fstatSync(fd).size;
  const head = new Uint8Array(Math.min(size, WINDOW_BYTES));
  readSync(fd, head, 0, head.length, 0);
  let tail = null, tailStart = size;
  if (size > WINDOW_BYTES) {
    tailStart = Math.max(WINDOW_BYTES, size - WINDOW_BYTES);
    tail = new Uint8Array(size - tailStart);
    readSync(fd, tail, 0, tail.length, tailStart);
  }
  closeSync(fd);
  try { out.push({ result: analyzeWindows(head, tail, tailStart, size, { name: j.name, model: j.model ?? undefined }) }); }
  catch (e) { out.push({ error: true }); }
}
process.stdout.write(JSON.stringify(out));
"""


@unittest.skipUnless(NODE and VIDEO_PROBE_JS and os.path.isfile(VIDEO_PROBE_JS),
                     "node or RSV_INSPECT_PROBE_JS not available")
class DifferentialTest(unittest.TestCase):
    """Same bytes through video-probe.js (analyzeWindows) and rsv_inspect.analyze_windows: identical results."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="rsv-inspect-diff-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def compare(self, jobs):
        jobs_path = os.path.join(self.tmp, "jobs.json")
        runner = os.path.join(self.tmp, "runner.mjs")
        with open(jobs_path, "w") as f:
            json.dump(jobs, f)
        with open(runner, "w") as f:
            f.write(JS_RUNNER)
        p = subprocess.run([NODE, runner, os.path.abspath(VIDEO_PROBE_JS), jobs_path], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=300)
        self.assertEqual(p.returncode, 0, p.stderr.decode("utf-8", "replace"))
        js = json.loads(p.stdout.decode("utf-8"))
        self.assertEqual(len(js), len(jobs))
        for job, expected in zip(jobs, js):
            try:
                got = {"result": analyze_windows(*rsv_inspect.read_windows(job["path"]), name=job["name"],
                                                 model=job["model"])}
            except Exception:
                got = {"error": True}
            self.assertEqual(got, expected, job)

    def write(self, name, data):
        path = os.path.join(self.tmp, name)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def test_synthetic_and_fuzzed_files(self):
        def nal(n):
            return be32(len(n)) + n
        idr = b"\x65" + b"\x07" * 40
        bases = [
            FTYP_ISOM + box("mdat", zeros(64)) + moov(chunk_offset=36),
            FTYP_ISOM + box("mdat", zeros(16)) + moov(tag="hvc1", with_avcc=False, chunk_offset=36),
            rsv_hs(),
            mp4_hs(),
            mp4_hs(with_rtmd=False),
            hevc_in_mdat(),
            FTYP_ISOM + moov(chunk_offset=600) + box("mdat", zeros(256)),
            FTYP_ISOM + be32(0) + s("mdat") + nal(SPS_720P) + nal(PPS_720P) + nal(idr) + nal(idr),
            FTYP_ISOM + mdat64(10 ** 7, zeros(1000)),
            sony_mp4(audio_channels=2, rtmd_model="ILME-FX3 1"),
            sony_mp4(audio_channels=4),
            rsv_4k(),
            FTYP_XAVC + mdat64(0, rtmd_sample(), rtmd_sample(), zeros(2048)),
            b"<!DOCTYPE html><html><body>Quota exceeded</body></html>",
            FTYP_ISOM + be32(0) + s("mdat") + nal(b"\x06" + b"\x05" * 20) + nal(idr) + nal(b"\x41" + b"\x09" * 30)
            + b"\xff" * 64,
        ]
        jobs = []
        rnd = random.Random(4242)
        for i, base in enumerate(bases):
            for name in ("C%04d.MP4" % i, "C%04d.RSV" % i):
                path = self.write(name, base)
                for model in (None, "A7S III", "FX3"):
                    jobs.append({"path": path, "name": name, "model": model})
        for it in range(600):
            base = bases[it % len(bases)]
            b = bytearray(base[:1 + rnd.randrange(len(base))])
            for _ in range(1 + rnd.randrange(8)):
                b[rnd.randrange(len(b))] = rnd.randrange(256)
            name = "F%04d.%s" % (it, "RSV" if it % 3 == 0 else "MP4")
            jobs.append({"path": self.write(name, bytes(b)), "name": name, "model": None if it % 5 else "FX3"})
        self.compare(jobs)

    def test_big_files(self):
        size = 12 * 1024 * 1024
        m = moov(chunk_offset=100)
        first = 5 * 1024 * 1024
        second = size - len(FTYP_ISOM) - first - len(m)
        parts = FTYP_ISOM + be32(first) + s("mdat") + zeros(first - 8) + be32(second) + s("mdat") + zeros(second - 8)
        jobs = []
        for name, data in (("gap_ok.mp4", parts + m), ("gap_none.mp4", parts + box("free", zeros(len(m) - 8))),
                           ("sps8.RSV", FTYP_ISOM + be32(0) + b"mdat" + (be32(4) + b"\x67\xff\xff\xff") * 524288),
                           ("x67.RSV", FTYP_ISOM + be32(0) + b"mdat" + b"\x67" * (4 * 1024 * 1024)),
                           ("big_avc.mp4", big_nals(b"\x41")), ("big_hevc.mp4", big_nals(b"\x26\x01")),
                           ("big_avc_1mb.RSV", big_nals(b"\x41", count=5, size=1000 * 1000)),
                           ("big_avc_5mb.RSV", big_nals(b"\x41", count=3, size=5 * 1000 * 1000)),
                           ("annexb.RSV", FTYP_ISOM + be32(0) + b"mdat" + (b"\x00\x00\x01\x67" + bytes(range(256)))
                            * 16384)):
            jobs.append({"path": self.write(name, data), "name": name, "model": None})
        self.compare(jobs)

    @unittest.skipUnless(SAMPLE, "RSV_INSPECT_SAMPLE not set")
    def test_sample_file(self):
        self.compare([{"path": SAMPLE, "name": "lazaclip-sample.rsv", "model": m} for m in (None, "A7S III", "FX3")])

    @unittest.skipUnless(CAMERA_SAMPLES and os.path.isdir(CAMERA_SAMPLES), "RSV_INSPECT_CAMERA_SAMPLES not set")
    def test_camera_originals(self):
        jobs = []
        for root, dirs, files in os.walk(CAMERA_SAMPLES):
            dirs.sort()
            for f in sorted(files):
                if f.lower().endswith((".rsv", ".mp4", ".mov")):
                    for model in (None, "A7S III", "FX3"):
                        jobs.append({"path": os.path.join(root, f), "name": f, "model": model})
        if not jobs:
            self.skipTest("no camera files")
        self.compare(jobs)


if __name__ == "__main__":
    unittest.main()
