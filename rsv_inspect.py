# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Aphex Coding
"""rsv-inspect: check Sony .RSV files (interrupted recordings) and MP4/MOV files. Read-only, no repair.

Single file, Python >= 3.8, standard library only, no network access.

Only two windows of every file are read: the first 4 MB and the last 4 MB (seek + read), never the whole
file. Camera files are often 40+ GB; the check takes about the same time for a 10 MB clip and a 100 GB one.

This is a port of the browser checker on rsv.aphexcoding.tech (same result fields, limits and mode list).

    python rsv_inspect.py C0001.RSV
    python rsv_inspect.py /media/card/PRIVATE/M4ROOT/CLIP --json
    python rsv_inspect.py C0001.RSV --model "A7S III"
"""

import argparse
import json
import math
import os
import re
import stat
import struct
import sys

__version__ = "0.1.0"

WINDOW_BYTES = 4 * 1024 * 1024

# Modes that a rebuild has been confirmed for WITHOUT a reference clip, in tests on original camera recordings
# (oracle: the original moov + ffmpeg framemd5):
# - A7S III (ILCE-7SM3), firmware 2020: XAVC S 4:2:0 8-bit, XAVC S 4:2:2 10-bit, XAVC S-I Intra, XAVC HS;
# - FX3 (ILME-FX3), firmware 2026: XAVC S H.264 4K 59.94p 4:2:0 8-bit, LPCM 2 channels.
# Anything outside this list is "not tested" -> recoverable_without_reference = None (never overstated).
CONFIRMED_NO_REFERENCE_MODES = (
    {"id": "a7s3-xavcs-420-8bit", "models": ("ILCE-7SM3",), "label": "XAVC S 4K 59.94p 4:2:0 8-bit (H.264)",
     "codec": "h264", "width": 3840, "height": 2160, "fps": 59.94, "chroma_format": 1, "bit_depth": 8},
    {"id": "a7s3-xavcs-422-10bit", "models": ("ILCE-7SM3",), "label": "XAVC S 4K 59.94p 4:2:2 10-bit (H.264)",
     "codec": "h264", "width": 3840, "height": 2160, "fps": 59.94, "chroma_format": 2, "bit_depth": 10},
    {"id": "a7s3-xavcsi-intra", "models": ("ILCE-7SM3",), "label": "XAVC S-I 4K 23.98p 4:2:2 10-bit (H.264 Intra)",
     "codec": "h264", "width": 3840, "height": 2160, "fps": 23.976, "chroma_format": 2, "bit_depth": 10},
    {"id": "a7s3-xavchs-hevc", "models": ("ILCE-7SM3",), "label": "XAVC HS 4K 23.98p 4:2:2 10-bit (H.265)",
     "codec": "hevc", "width": 3840, "height": 2160, "fps": 23.976, "chroma_format": 2, "bit_depth": 10},
    {"id": "fx3-xavcs-420-8bit", "models": ("ILME-FX3",), "label": "XAVC S 4K 59.94p 4:2:0 8-bit (H.264), 2-ch audio",
     "codec": "h264", "width": 3840, "height": 2160, "fps": 59.94, "chroma_format": 1, "bit_depth": 8,
     "audio_channels": 2},
)

# Sony model codes -> marketing names (display only).
SONY_MODEL_NAMES = {
    "ILCE-7SM3": "A7S III", "ILME-FX3": "FX3", "ILME-FX30": "FX30", "ILCE-7S": "a7S", "ILCE-7SM2": "a7S II",
    "ILCE-7M4": "A7 IV", "ILCE-7M3": "A7 III", "ILCE-1": "A1", "ILCE-7RM5": "A7R V", "ILCE-6700": "A6700",
}

# ---------------------------------------------------------------- bytes

# JavaScript's String.prototype.trim() / \s, restricted to what can appear in Latin-1 text, plus the rest of the
# Unicode set for user input (normalize_model). Python's own str.strip() and \s differ (\x1c-\x1f, \x85).
_JS_WS = "\t\n\x0b\x0c\r \xa0" + "".join(chr(c) for c in (0x1680, 0x2000)) + "-" + "".join(
    chr(c) for c in (0x200A, 0x2028, 0x2029, 0x202F, 0x205F, 0x3000, 0xFEFF))  # "-": range U+2000..U+200A
_JS_WS_RUN = re.compile("[" + _JS_WS + "]+")
_JS_TRIM = re.compile("^[" + _JS_WS + "]+|[" + _JS_WS + "]+\\Z")


def _js_trim(s):
    return _JS_TRIM.sub("", s)


def _u16(b, o):
    return (b[o] << 8) | b[o + 1]


def _u32(b, o):
    return (b[o] << 24) | (b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]


def _u64(b, o):
    return (_u32(b, o) << 32) | _u32(b, o + 4)


def _u16_loose(b, o):
    """u16 where missing bytes past the end read as 0 (what the JS original does with `undefined`)."""
    hi = b[o] if 0 <= o < len(b) else 0
    lo = b[o + 1] if 0 <= o + 1 < len(b) else 0
    return (hi << 8) | lo


def _ascii(b, o, n):
    return bytes(b[o:o + n]).decode("latin-1")


def _find(buf, pat, start=0, end=None):
    """Index of `pat` fully inside buf[start:end], or -1 (indexOf in the JS original)."""
    if end is None:
        end = len(buf)
    return buf.find(pat, max(0, start), max(0, end))


def _eq(buf, off, pat):
    if off < 0 or off + len(pat) > len(buf):
        return False
    return buf[off:off + len(pat)] == pat


class _Source(object):
    """File view built from two windows: [0, len(head)) and [tail_start, tail_start + len(tail))."""

    def __init__(self, head, tail, tail_start, size):
        self.head = head
        self.tail = tail
        self.tail_start = tail_start
        self.size = size

    def read_at(self, off, length):
        """Exactly `length` bytes from `off` if they lie entirely inside one window, else None."""
        head, tail = self.head, self.tail
        if off >= 0 and off + length <= len(head):
            return head[off:off + length]
        if tail is not None and off >= self.tail_start and off + length <= self.tail_start + len(tail):
            return tail[off - self.tail_start:off - self.tail_start + length]
        return None

    def read_avail(self, off, length):
        """Up to `length` bytes from `off`: as many as lie contiguously in the window that holds `off`."""
        head, tail = self.head, self.tail
        if 0 <= off < len(head):
            return head[off:max(off, min(len(head), off + length))]
        if tail is not None and self.tail_start <= off < self.tail_start + len(tail):
            s = off - self.tail_start
            return tail[s:max(s, min(len(tail), s + length))]
        return None


# ---------------------------------------------------------------- top-level boxes


def _is_box_type(b, o):
    alnum = 0
    for i in range(4):
        c = b[o + i]
        an = 48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122
        if not an and c != 32:
            return False
        if an:
            alnum += 1
    return alnum > 0 and b[o] != 32


# First box of an MP4/MOV/.RSV file (otherwise this is not an ISO BMFF container, e.g. an HTML "download error" page).
_FIRST_BOX_TYPES = frozenset(["ftyp", "mdat", "moov", "free", "skip", "wide", "uuid", "pnot", "junk", "styp",
                              "sidx", "moof", "meta"])


def _atom(type_, off, hl, size, open_, **extra):
    a = {"type": type_, "off": off, "hl": hl, "size": size, "end": off + size, "open": open_}
    a.update(extra)
    return a


def _walk_top_level(src):
    """Chain of boxes from offset 0. stop: "eof", "overrun" (last box ends past EOF), "junk" (garbage instead of
    a header), "gap" (next header lies in the unread middle of the file), "notbox" (file does not start with a box)."""
    atoms = []
    off = 0
    stop = "eof"
    while off + 8 <= src.size:
        h = src.read_avail(off, 16)
        if h is None or len(h) < 8:
            stop = "gap"
            break
        if not _is_box_type(h, 4) or (off == 0 and _ascii(h, 4, 4) not in _FIRST_BOX_TYPES):
            stop = "notbox" if off == 0 else "junk"
            break
        type_ = _ascii(h, 4, 4)
        size = _u32(h, 0)
        hl = 8
        open_ = False
        if size == 1:
            if len(h) < 16:
                stop = "gap"
                break
            size = _u64(h, 8)
            hl = 16
            if size == 0:
                open_ = True  # Sony .RSV: 64-bit size 0 = "to the end of the file"
        elif size == 0:
            open_ = True
        if open_:
            size = src.size - off
        if size < hl:  # e.g. mdat with a placeholder size (recording stopped before the size was written)
            atoms.append({"type": type_, "off": off, "hl": hl, "size": src.size - off, "end": src.size,
                          "open": True, "placeholder": True})
            stop = "junk"
            break
        atoms.append(_atom(type_, off, hl, size, open_))
        if off + size > src.size:
            stop = "overrun"
            break
        off += size
    return atoms, stop


_TAIL_MOOV_CANDIDATES = 64  # limits against a hostile tail (e.g. thousands of "00000008 moov")
_TAIL_CHAIN_STEPS = 4096


def _find_moov_in_tail(src):
    """When the chain runs into the unread middle: look in the tail for a `moov` that closes the file."""
    if src.tail is None:
        return None
    tail = src.tail
    i = 0
    candidates = 0
    steps = 0
    while True:
        i = _find(tail, b"moov", i)
        if i < 0:
            break
        candidates += 1
        if candidates > _TAIL_MOOV_CANDIDATES:
            return None
        off = src.tail_start + i - 4
        h = src.read_at(off, 8)
        if h is not None:
            size = _u32(h, 0)
            end = off + size
            ok = size >= 8 and end <= src.size
            # only valid boxes may follow, up to the end of the file
            while ok and end + 8 <= src.size:
                steps += 1
                if steps > _TAIL_CHAIN_STEPS:
                    return None
                n = src.read_at(end, 8)
                if n is None or not _is_box_type(n, 4) or _u32(n, 0) < 8:
                    ok = False
                    break
                end += _u32(n, 0)
            if ok and end == src.size:
                return _atom("moov", off, 8, size, False, fromTail=True)
        i += 1
    return None


# ---------------------------------------------------------------- moov


def _children(b, start, end):
    off = start
    while off + 8 <= end:
        size = _u32(b, off)
        type_ = _ascii(b, off + 4, 4)
        hl = 8
        if size == 1:
            if off + 16 > end:
                return
            size = _u64(b, off + 8)
            hl = 16
        elif size == 0:
            size = end - off
        if size < hl or off + size > end:  # cut or damaged box: stop here
            return
        yield type_, off + hl, off + size
        off += size


_CONTAINERS = frozenset(["trak", "mdia", "minf", "stbl", "edts", "dinf"])

_MAX_DEPTH = 16  # moov/trak/mdia/minf/stbl is 5 levels; deeper = damaged or hostile file


def _collect(b, start, end, out, depth=0):
    if depth > _MAX_DEPTH:
        return
    for type_, s, e in _children(b, start, end):
        if type_ in _CONTAINERS:
            _collect(b, s, e, out, depth + 1)
        elif type_ not in out:
            out[type_] = b[s:e]


def _timescale_duration(body):
    if body is None or len(body) < 20:
        return None
    if body[0] == 1:
        if len(body) < 32:
            return None
        return {"timescale": _u32(body, 20), "duration": _u64(body, 24)}
    return {"timescale": _u32(body, 12), "duration": _u32(body, 16)}


def _parse_track(t):
    tr = {"handler": None, "timescale": 0, "duration": 0, "width": 0, "height": 0, "entryType": None,
          "entry": None, "stts": [], "maxChunkOffset": -1, "sampleCount": None}
    hdlr = t.get("hdlr")
    if hdlr is not None and len(hdlr) >= 12:
        tr["handler"] = _ascii(hdlr, 8, 4)
    md = _timescale_duration(t.get("mdhd"))
    if md:
        tr.update(md)
    tkhd = t.get("tkhd")
    if tkhd is not None and len(tkhd) > 0:
        w_off = 88 if tkhd[0] == 1 else 76
        if len(tkhd) >= w_off + 8:
            tr["width"] = _u32(tkhd, w_off) // 65536
            tr["height"] = _u32(tkhd, w_off + 4) // 65536
    stsd = t.get("stsd")
    if stsd is not None and len(stsd) >= 16:
        size = _u32(stsd, 8)
        tr["entryType"] = _ascii(stsd, 12, 4)
        tr["entry"] = stsd[16:max(16, min(len(stsd), 8 + size))]
    stts = t.get("stts")
    if stts is not None and len(stts) >= 8:
        n = min(_u32(stts, 4), (len(stts) - 8) // 8)
        vals = struct.unpack_from(">%dI" % (2 * n), stts, 8)
        tr["stts"] = [(vals[2 * k], vals[2 * k + 1]) for k in range(n)]
    stsz = t.get("stsz")
    if stsz is not None and len(stsz) >= 12:
        tr["sampleCount"] = _u32(stsz, 8)
    for key, w in (("stco", 4), ("co64", 8)):
        b = t.get(key)
        if b is None or len(b) < 8:
            continue
        n = min(_u32(b, 4), (len(b) - 8) // w)
        if n > 0:
            v = max(struct.unpack_from(">%d%s" % (n, "I" if w == 4 else "Q"), b, 8))
            if v > tr["maxChunkOffset"]:
                tr["maxChunkOffset"] = v
    return tr


def _parse_moov(b):
    """Parse `moov` (the buffer may be cut: take what is there)."""
    out = {"mvhd": None, "tracks": []}
    for type_, s, e in _children(b, 8, len(b)):
        if type_ == "mvhd":
            out["mvhd"] = _timescale_duration(b[s:e])
        elif type_ == "trak":
            t = {}
            _collect(b, s, e, t)
            out["tracks"].append(_parse_track(t))
    return out


def _avc_from_avcc(b):
    if len(b) < 7 or b[0] != 1:
        return None
    off = 6
    sps = []
    for _ in range(b[5] & 0x1F):
        n = _u16_loose(b, off)
        sps.append(b[off + 2:off + 2 + n])
        off += 2 + n
    return sps


def _hevc_from_hvcc(b):
    if len(b) < 23 or b[0] != 1:
        return None
    out = {32: [], 33: [], 34: []}
    off = 23
    a = 0
    while a < b[22] and off + 3 <= len(b):
        typ = b[off] & 0x3F
        count = _u16(b, off + 1)
        off += 3
        k = 0
        while k < count and off + 2 <= len(b):
            n = _u16(b, off)
            if typ in out:
                out[typ].append(b[off + 2:off + 2 + n])
            off += 2 + n
            k += 1
        a += 1
    return {"vps": out[32], "sps": out[33]}


# ---------------------------------------------------------------- SPS/VPS


class _BitstreamError(ValueError):
    pass


class _BitReader(object):
    def __init__(self, data):
        self.data = data
        self.pos = 0

    def u(self, n):
        if self.pos + n > len(self.data) * 8:
            raise _BitstreamError("bitstream overrun")
        v = 0
        data = self.data
        for _ in range(n):
            v = v * 2 + ((data[self.pos >> 3] >> (7 - (self.pos & 7))) & 1)
            self.pos += 1
        return v

    def ue(self):
        zeros = 0
        while self.u(1) == 0:
            zeros += 1
            if zeros > 31:
                raise _BitstreamError("ue(v) out of range")
        return 2 ** zeros - 1 + self.u(zeros)

    def se(self):
        k = self.ue()
        return (k + 1) // 2 if k & 1 else -(k // 2)

    def skip(self, n):
        if self.pos + n > len(self.data) * 8:
            raise _BitstreamError("bitstream overrun")
        self.pos += n

    def count(self, limit=1024):
        v = self.ue()
        if v > limit:
            raise _BitstreamError("count exceeds limit")
        return v


def _rbsp(p):
    if b"\x00\x00\x03" not in p:  # nothing to remove (fast path, same result)
        return bytes(p)
    out = bytearray()
    zeros = 0
    for b in p:
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
    return bytes(out)


def _norm_timing(scale, duration):
    if duration > 1001 and duration % 1001 == 0 and scale % (duration // 1001) == 0:
        k = duration // 1001
        return scale // k, 1001
    while scale % 2 == 0 and duration % 2 == 0 and duration > 1:
        scale //= 2
        duration //= 2
    return scale, duration


_HIGH_PROFILES = frozenset([100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134, 135])


def _skip_scaling_list(r, size):
    last = 8
    nxt = 8
    for _ in range(size):
        if nxt != 0:
            nxt = (last + r.se() + 256) % 256
        last = last if nxt == 0 else nxt


def _parse_avc_sps(nal):
    """H.264 SPS (NAL with a 1-byte header) -> {codec, width, height, chroma_format, bit_depth, profile, fps}."""
    r = _BitReader(_rbsp(nal[1:]))
    p = {"codec": "h264", "width": 0, "height": 0, "chroma_format": 1, "bit_depth": 8, "profile": 0, "level": 0,
         "fps": None}
    p["profile"] = r.u(8)
    r.u(8)
    p["level"] = r.u(8)
    r.ue()
    if p["profile"] in _HIGH_PROFILES:
        p["chroma_format"] = r.ue()
        if p["chroma_format"] == 3:
            r.u(1)
        p["bit_depth"] = r.ue() + 8
        r.ue()
        r.u(1)
        if r.u(1):
            for i in range(8 if p["chroma_format"] != 3 else 12):
                if r.u(1):
                    _skip_scaling_list(r, 16 if i < 6 else 64)
    r.ue()  # log2_max_frame_num
    poc_type = r.ue()
    if poc_type == 0:
        r.ue()
    elif poc_type == 1:
        r.u(1)
        r.se()
        r.se()
        n = r.count(255)
        for _ in range(n):
            r.se()
    r.ue()
    r.u(1)
    w_mbs = r.ue() + 1
    h_units = r.ue() + 1
    frame_mbs_only = r.u(1)
    if not frame_mbs_only:
        r.u(1)
    r.u(1)
    crop = [0, 0, 0, 0]
    if r.u(1):
        crop = [r.ue(), r.ue(), r.ue(), r.ue()]
    cf = p["chroma_format"]
    sub_w = 1 if cf in (0, 3) else 2
    sub_h = 2 if cf == 1 else 1
    cux = 1 if cf == 0 else sub_w
    cuy = (1 if cf == 0 else sub_h) * (2 - frame_mbs_only)
    p["width"] = w_mbs * 16 - cux * (crop[0] + crop[1])
    p["height"] = h_units * 16 * (2 - frame_mbs_only) - cuy * (crop[2] + crop[3])
    try:
        if r.u(1):  # VUI
            if r.u(1):
                if r.u(8) == 255:
                    r.skip(32)
            if r.u(1):
                r.u(1)
            if r.u(1):
                r.skip(4)
                if r.u(1):
                    r.skip(24)
            if r.u(1):
                r.ue()
                r.ue()
            if r.u(1):
                units = r.u(32)
                scale = r.u(32)
                if units and scale:  # H.264: time_scale counts fields, a frame = 2 * num_units_in_tick
                    s, d = _norm_timing(scale, 2 * units)
                    p["fps"] = s / d
    except Exception:  # incomplete VUI: frame rate unknown
        pass
    return p


def _skip_ptl(r, msl1):
    r.skip(96)
    prof = []
    lvl = []
    for _ in range(msl1):
        prof.append(r.u(1))
        lvl.append(r.u(1))
    if msl1 > 0:
        r.skip(2 * (8 - msl1))
    for i in range(msl1):
        if prof[i]:
            r.skip(88)
        if lvl[i]:
            r.skip(8)


def _parse_hevc_sps(nal):
    """HEVC SPS (NAL with a 2-byte header)."""
    data = _rbsp(nal[2:])
    r = _BitReader(data)
    p = {"codec": "hevc", "width": 0, "height": 0, "chroma_format": 1, "bit_depth": 8, "profile": 0, "level": 0,
         "fps": None}
    r.skip(4)
    msl = r.u(3)
    r.u(1)
    p["profile"] = (data[1] if len(data) > 1 else 0) & 0x1F
    p["level"] = data[12] if len(data) > 12 else None
    _skip_ptl(r, msl)
    r.ue()
    p["chroma_format"] = r.ue()
    if p["chroma_format"] == 3:
        r.u(1)
    w = r.ue()
    h = r.ue()
    if r.u(1):
        sub_w = 1 if p["chroma_format"] in (0, 3) else 2
        sub_h = 2 if p["chroma_format"] == 1 else 1
        left, right, top, bottom = r.ue(), r.ue(), r.ue(), r.ue()
        w -= sub_w * (left + right)
        h -= sub_h * (top + bottom)
    p["width"] = w
    p["height"] = h
    p["bit_depth"] = r.ue() + 8
    return p


def _hevc_vps_fps(nal):
    """Frame rate from timing_info in a VPS, or None."""
    try:
        r = _BitReader(_rbsp(nal[2:]))
        r.skip(12)
        msl = r.u(3)
        r.skip(17)
        _skip_ptl(r, msl)
        present = r.u(1)
        for _ in range(0 if present else msl, msl + 1):
            r.ue()
            r.ue()
            r.ue()
        max_layer_id = r.u(6)
        n = r.count(1024)
        for _ in range(n):
            r.skip(max_layer_id + 1)
        if r.u(1):
            units = r.u(32)
            scale = r.u(32)
            if units and scale:
                s, d = _norm_timing(scale, units)
                return s / d
    except Exception:  # no timing_info
        pass
    return None


def _codec_info(codec, vps, sps):
    if not sps:
        return None
    try:
        p = _parse_hevc_sps(sps[0]) if codec == "hevc" else _parse_avc_sps(sps[0])
        if codec == "hevc" and p["fps"] is None:
            for v in vps:
                p["fps"] = _hevc_vps_fps(v)
                if p["fps"]:
                    break
        if not (0 < p["width"] <= 16384 and 0 < p["height"] <= 16384):
            return None
        return p
    except Exception:
        return None


# ---------------------------------------------------------------- Sony rtmd

_KLV_PREFIX = b"\x06\x0e\x2b\x34"
_KEY_OFFSET = 28
_MAX_RTMD_SAMPLE = 1024 * 1024
_MAX_PARAM_NAL = 4096
_MAX_PARAM_SETS = 16  # a camera writes 1 SPS and <= 4 PPS; more distinct ones = garbage, stop


def _find_first_rtmd(b, start, limit, strict):
    pos = start
    while True:
        i = _find(b, _KLV_PREFIX, pos, limit)
        if i < 0:
            return -1
        cand = i - _KEY_OFFSET
        if cand >= start and (not strict or (b[cand] == 0x00 and b[cand + 1] == 0x1C)):
            return cand
        pos = i + 1


def _element_length(s, i):
    if i >= 8:
        tag, length, total, tag2 = _u16(s, i - 8), _u16(s, i - 6), _u16(s, i - 4), _u16(s, i - 2)
        if 4 <= length <= _MAX_PARAM_NAL and total == length + 4 and tag2 == tag + 1 and (tag & 0xFF) == 0x03:
            return length
    if i >= 11 and s[i - 2] == 0x02 and s[i - 1] == 0x01 and s[i - 7] == 0:
        length = _u32(s, i - 11)
        if 4 <= length <= _MAX_PARAM_NAL and _u32(s, i - 6) == length + 4:
            return length
    return None


# bytes that can start a parameter-set NAL (H.264 SPS/PPS with nal_ref_idc != 0, HEVC VPS/SPS/PPS)
_PARAM_START = re.compile(rb"[\x27\x47\x67\x28\x48\x68\x40-\x45]")


def _extract_parameter_sets(sample):
    """Parameter-set NALs from an rtmd sample -> {codec, vps, sps} or None."""
    hevc = {32: [], 33: [], 34: []}
    avc = {7: [], 8: []}
    full = False

    def add(lst, nal):
        if nal not in lst:
            lst.append(nal)
        return len(lst) >= _MAX_PARAM_SETS

    for m in _PARAM_START.finditer(sample, 8, max(8, len(sample) - 4)):
        if full:
            break
        i = m.start()
        h0 = sample[i]
        length = _element_length(sample, i)
        if length is None or i + length > len(sample):
            continue
        nal = sample[i:i + length]
        ht = (h0 >> 1) & 0x3F
        if 32 <= ht <= 34 and nal[1] == 0x01:
            full = add(hevc[ht], nal) or full
            continue
        at = h0 & 0x1F
        if at in (7, 8) and (h0 >> 5) & 3:
            full = add(avc[at], nal) or full
    if hevc[32] and hevc[33] and hevc[34]:
        return {"codec": "hevc", "vps": hevc[32], "sps": hevc[33]}
    if avc[7] and avc[8]:
        return {"codec": "h264", "vps": [], "sps": avc[7]}
    return None


def _find_rtmd(head, search_from):
    """First `rtmd` sample in the head window -> None | {offset, sampleSize, sample, params}."""
    first = _find_first_rtmd(head, search_from, len(head), True)
    if first < 0:
        first = _find_first_rtmd(head, search_from, len(head), False)
    if first < 0:
        return None
    sig = head[first:first + 4]
    key = head[first + _KEY_OFFSET:first + _KEY_OFFSET + 16]
    sample_size = 0
    for step in range(512, _MAX_RTMD_SAMPLE + 1, 512):
        at = first + step
        if at + _KEY_OFFSET + 16 > len(head):
            break
        if _eq(head, at, sig) and _eq(head, at + _KEY_OFFSET, key):
            sample_size = step
            break
    if not sample_size:
        return None  # cannot determine the rtmd sample size
    sample = head[first:first + sample_size]
    return {"offset": first, "sampleSize": sample_size, "sample": sample, "params": _extract_parameter_sets(sample)}


# ---------------------------------------------------------------- NALs in mdat without moov / without rtmd


def _avc_header_ok(h):
    if h & 0x80:
        return False
    t = h & 0x1F
    ref = (h >> 5) & 3
    if t < 1 or t > 12:
        return False
    if t in (5, 7, 8) and not ref:
        return False
    if t >= 9 and ref:
        return False
    if t == 6 and ref:
        return False
    return True


def _hevc_header_ok(h0, h1):
    if h0 & 0x80:
        return False
    t = (h0 >> 1) & 0x3F
    if 10 <= t <= 15 or 22 <= t <= 31 or t > 40:
        return False
    return (h0 & 1) == 0 and (h1 & 0xF8) == 0 and (h1 & 7) != 0


def _chain_types(b, pos, hevc, want):
    """Length-prefixed NAL chain from `pos`: types of consecutive NALs valid for the codec (at most `want`)."""
    types = []
    n = len(b)
    while len(types) < want and pos + 6 <= n:
        length = _u32(b, pos)
        if length < 2 or length > 64 * 1024 * 1024:
            break
        if not (_hevc_header_ok(b[pos + 4], b[pos + 5]) if hevc else _avc_header_ok(b[pos + 4])):
            break
        types.append((b[pos + 4] >> 1) & 0x3F if hevc else b[pos + 4] & 0x1F)
        pos += 4 + length
        if pos > n:  # the last NAL runs past the window
            break
    return types


def _chain_length(b, pos, hevc, want):
    return len(_chain_types(b, pos, hevc, want))


def _has_irap(types, hevc):
    return any((16 <= t <= 21) if hevc else t == 5 for t in types)


_MAX_SPS_ATTEMPTS = 256

# Positions where one of the two SPS checks of _sniff_nals can fire; at every other position both are no-ops.
# Length-prefixed SPS: the length must be 4..1024 (bytes 00 00 0[0-4] xx) and the NAL header 27/47/67 or 42 01.
# Annex B SPS: start code 00 00 01 and the same headers.
_SPS_CANDIDATE = re.compile(
    rb"(?=\x00\x00[\x00-\x04][\s\S](?:[\x27\x47\x67]|\x42\x01)|\x00\x00\x01(?:[\x27\x47\x67]|\x42\x01))")
# Positions where a length-prefixed NAL chain can start: first length byte 0 (the scan only looks there), length >= 2
# (not 00 00 00 0[01]) and a NAL header byte at i+4 with the forbidden bit clear (both codecs require it). With the
# first byte 0 the length is below 16 MB, so the 64 MB cap never applies.
# A NAL from any other position is 16 MB or longer, so no chain of the required length fits in the 4 MB window.
_CHAIN_CANDIDATE = re.compile(rb"\x00(?=[\s\S]{3}[\x00-\x7f])(?!\x00\x00[\x00\x01])")


def _sniff_nals(b, frm):
    """Codec from mdat payload without moov: (1) an SPS with a 4-byte length or after an Annex B start code
    (then also the resolution); (2) otherwise a chain of >= 4 valid length-prefixed NALs (codec only)."""
    end = len(b)
    attempts = 0  # cap on SPS parse attempts (hostile data with an "SPS" every few bytes)
    for m in _SPS_CANDIDATE.finditer(b, max(0, frm)):
        i = m.start()
        if not (i + 8 < end and attempts < _MAX_SPS_ATTEMPTS):
            break
        c = b[i + 4]
        # SPS with a length prefix (AVCC/HVCC inside mdat)
        if c in (0x67, 0x27, 0x47) or (c == 0x42 and b[i + 5] == 0x01):
            length = _u32(b, i)
            if 4 <= length <= 1024 and i + 4 + length <= end:
                attempts += 1
                p = _codec_info("hevc" if c == 0x42 else "h264", [], [b[i + 4:i + 4 + length]])
                if p and _chain_length(b, i, c == 0x42, 2) >= 2:
                    q = dict(p)
                    q["source"] = "sps"
                    return q
        # SPS after a 00 00 01 start code
        if b[i] == 0 and b[i + 1] == 0 and b[i + 2] == 1:
            h = b[i + 3]
            hevc = h == 0x42 and b[i + 4] == 0x01
            if hevc or h in (0x67, 0x27, 0x47):
                attempts += 1
                j = _find(b, b"\x00\x00\x01", i + 4, min(end, i + 4 + 2048))
                if j < 0:
                    j = min(end, i + 4 + 1024)
                p = _codec_info("hevc" if hevc else "h264", [], [b[i + 3:j]])
                if p:
                    q = dict(p)
                    q["source"] = "annexb"
                    return q
    # start of mdat payload: a key frame (SEI/AUD + IDR/IRAP), usually followed by audio; 3 NALs are enough
    for hevc in (False, True):
        types = _chain_types(b, frm, hevc, 3)
        if len(types) >= 3 and _has_irap(types, hevc):
            return {"codec": "hevc" if hevc else "h264", "width": None, "height": None, "fps": None,
                    "source": "chain"}
    limit = min(end, frm + 1024 * 1024)
    for m in _CHAIN_CANDIDATE.finditer(b, max(0, frm), max(0, limit)):
        i = m.start()
        if i + 6 >= limit:
            break
        if _chain_length(b, i, False, 4) >= 4:
            return {"codec": "h264", "width": None, "height": None, "fps": None, "source": "chain"}
        if _chain_length(b, i, True, 4) >= 4:
            return {"codec": "hevc", "width": None, "height": None, "fps": None, "source": "chain"}
    return None


# ---------------------------------------------------------------- Sony model

_MODEL_RE = re.compile(r"(?:ILCE|ILME|ILCA|DSC|FDR|HDR|PXW|ZV|NEX|SLT|DCR)-[A-Z0-9]{1,10}")
_DEVICE_RE = re.compile('<Device[\t\n\x0b\x0c\r \xa0][^>]{0,480}?\\bmodelName="([^"]{1,40})"', re.ASCII)
_RTMD_TEXT_SPLIT = re.compile("[\t\n\x0b\x0c\r \xa0\x00]")


def _valid_model(s):
    return _MODEL_RE.fullmatch(s) is not None


def _model_from_xml(b):
    """Model from NonRealTimeMeta XML (`<Device manufacturer="Sony" modelName="...">` in the meta box at the end)."""
    i = 0
    for _ in range(16):
        i = _find(b, b"<Device", i)
        if i < 0:
            break
        s = bytes(b[i:min(len(b), i + 512)]).decode("latin-1")  # <= 512 B window, no regex over the whole tail
        m = _DEVICE_RE.match(s)
        if m:
            return m.group(1) if _valid_model(m.group(1)) else None  # e.g. "MODEL-NAME" in anonymised samples
        i += 7
    return None


def _model_from_rtmd(sample):
    """Model from an rtmd sample (FX3, firmware 2026: element 0x8114 = "ILME-FX3 <serial>"; A7S III 2020 lacks it)."""
    i = 0
    n = len(sample)
    while True:
        i = _find(sample, b"\x81\x14", i)
        if i < 0 or i + 4 >= n:
            return None
        length = _u16(sample, i + 2)
        if 4 <= length <= 128 and i + 4 + length <= n:
            text = _RTMD_TEXT_SPLIT.split(bytes(sample[i + 4:i + 4 + length]).decode("latin-1"), 1)[0]
            if _valid_model(text):
                return text
        i += 1


# ---------------------------------------------------------------- result

_CODEC_BY_TAG = {"avc1": "h264", "avc3": "h264", "hvc1": "hevc", "hev1": "hevc"}


def _round(x, n=3):
    """Math.round(x * 10**n) / 10**n from the JS original (ties go up); whole numbers come back as int."""
    if x is None:
        return None
    x = float(x)
    if not math.isfinite(x):
        return None
    v = x * (10 ** n)
    r = math.floor(v)
    if v - r >= 0.5:
        r += 1
    out = r / (10 ** n)
    return int(out) if out.is_integer() else out


def _match_mode(info, model):
    """Confirmed mode with these picture parameters (for a known model, only its own modes)."""
    if not info or not info.get("codec"):
        return None
    fps = info.get("fps")
    for m in CONFIRMED_NO_REFERENCE_MODES:
        if ((not model or model in m["models"]) and m["codec"] == info.get("codec")
                and m["width"] == info.get("width") and m["height"] == info.get("height")
                and fps is not None and abs(m["fps"] - fps) < 0.01
                and m["chroma_format"] == info.get("chroma_format") and m["bit_depth"] == info.get("bit_depth")):
            return m
    return None


def normalize_model(declared):
    """Model declared by the user ("FX3", "A7S III", "ILME-FX3", ...) -> Sony model code or None."""
    if not isinstance(declared, str):
        return None
    d = _JS_WS_RUN.sub(" ", _js_trim(declared).upper())
    if not d or len(d.encode("utf-16-le", "surrogatepass")) // 2 > 40:
        return None
    if _valid_model(d):
        return d
    for code, label in SONY_MODEL_NAMES.items():
        if label.upper() == d:
            return code
    return None


def empty_result():
    return {"container": "unknown", "brand": None, "codec": None, "codec_tag": None, "width": None, "height": None,
            "fps": None, "duration_estimate_s": None, "damage": "unknown",
            "sony": {"detected": False, "model": None, "model_name": None, "model_source": None, "mode": None,
                     "recoverable_without_reference": None}}


_RSV_NAME = re.compile(r"\.rsv\Z", re.ASCII | re.IGNORECASE)


def analyze_windows(head, tail, tail_start, size, name=None, model=None):
    """Pure function over the two windows. May raise on damaged data (probe_path catches that).

    head: bytes [0, len(head)); tail: bytes [tail_start, tail_start + len(tail)) or None when the file fits in
    the head window; size: size of the whole file; name: file name (".RSV" matters); model: camera model declared
    by the user (used only when the file does not carry one).
    """
    head = bytes(head)
    tail = None if tail is None else bytes(tail)
    res = empty_result()
    src = _Source(head, tail, tail_start, size)
    is_rsv_name = isinstance(name, str) and _RSV_NAME.search(name) is not None
    if size < 8:
        return res

    atoms, stop = _walk_top_level(src)
    compat = []
    ftyp = next((a for a in atoms if a["type"] == "ftyp"), None)
    if ftyp:
        b = src.read_avail(ftyp["off"] + ftyp["hl"], min(ftyp["size"] - ftyp["hl"], 256))
        if b is not None and len(b) >= 4:
            res["brand"] = _js_trim(_ascii(b, 0, 4)) or None
            o = 8
            while o + 4 <= len(b):
                compat.append(_ascii(b, o, 4))
                o += 4
    if atoms:
        res["container"] = "mov" if res["brand"] == "qt" else "mp4"

    moov = next((a for a in atoms if a["type"] == "moov"), None)
    if moov is None and stop == "gap":
        moov = _find_moov_in_tail(src)
    mdat = next((a for a in atoms if a["type"] == "mdat"), None)
    if moov or mdat:
        res["container"] = "mov" if res["brand"] == "qt" else "mp4"

    # --- Sony: rtmd in the head (from the start of mdat payload, or from 0 when the file does not start with boxes)
    data_start = mdat["off"] + mdat["hl"] if mdat else 0
    rtmd = _find_rtmd(head, data_start) if data_start < len(head) else None
    file_model = None
    if tail is not None:
        file_model = _model_from_xml(tail)
    if not file_model and head:
        file_model = _model_from_xml(head[max(0, len(head) - 1024 * 1024):])
    if not file_model and rtmd:
        file_model = _model_from_rtmd(rtmd["sample"])
    xavc_brand = res["brand"] == "XAVC" or "XAVC" in compat
    sony = res["sony"]
    sony["detected"] = bool(xavc_brand or rtmd or file_model)
    # the model stored in the file wins; the user's declaration is used only when the file has none (A7S III 2020)
    declared = normalize_model(model)
    sony["model_source"] = "file" if file_model else ("declared" if declared else None)
    cam = file_model or declared
    sony["model"] = cam
    sony["model_name"] = SONY_MODEL_NAMES.get(cam) if cam else None

    # --- moov -> healthy or cut container
    info = None  # {codec, width, height, fps, chroma_format, bit_depth}
    audio_channels = None
    damage = "unknown"
    if moov:
        complete = moov["end"] <= size
        buf = src.read_at(moov["off"], moov["size"]) if complete else src.read_avail(moov["off"], size - moov["off"])
        parsed = None
        if buf is not None and len(buf) >= 8:
            parsed = _parse_moov(buf)
        max_off = -1
        if parsed:
            video = next((t for t in parsed["tracks"] if t["handler"] == "vide"), None)
            audio = next((t for t in parsed["tracks"] if t["handler"] == "soun"), None)
            for t in parsed["tracks"]:
                max_off = max(max_off, t["maxChunkOffset"])
            if audio and audio["entry"] is not None and len(audio["entry"]) >= 20:
                audio_channels = _u16(audio["entry"], 16) or None
            if video:
                tag = video["entryType"]
                res["codec_tag"] = tag
                info = {"codec": _CODEC_BY_TAG.get(tag) or (_js_trim(tag).lower() if tag else None),
                        "width": None, "height": None, "fps": None, "chroma_format": None, "bit_depth": None}
                e = video["entry"]
                if e is not None and len(e) >= 28:
                    info["width"] = _u16(e, 24) or None
                    info["height"] = _u16(e, 26) or None
                if not info["width"] and video["width"]:
                    info["width"] = video["width"]
                    info["height"] = video["height"]
                if e is not None and len(e) > 78 and info["codec"] in ("h264", "hevc"):
                    for ctype, cs, ce in _children(e, 78, len(e)):
                        sp = None
                        if ctype == "avcC":
                            sps = _avc_from_avcc(e[cs:ce])
                            if sps is not None:
                                sp = _codec_info("h264", [], sps)
                        if ctype == "hvcC":
                            hv = _hevc_from_hvcc(e[cs:ce])
                            if hv is not None:
                                sp = _codec_info("hevc", hv["vps"], hv["sps"])
                        if sp:
                            info["chroma_format"] = sp["chroma_format"]
                            info["bit_depth"] = sp["bit_depth"]
                            info["fps"] = sp["fps"]
                            if not info["width"]:
                                info["width"] = sp["width"]
                                info["height"] = sp["height"]
                # frame rate from the container (what the camera wrote), not from VUI
                weights = {}
                for n, d in video["stts"]:
                    weights[d] = weights.get(d, 0) + n
                best, best_n = 0, -1
                for d, n in weights.items():
                    if n > best_n:
                        best, best_n = d, n
                if best and video["timescale"]:
                    info["fps"] = video["timescale"] / best
            mvhd = parsed["mvhd"]
            if mvhd and mvhd["timescale"]:
                res["duration_estimate_s"] = _round(float(mvhd["duration"]) / mvhd["timescale"])
            elif video and video["timescale"]:
                res["duration_estimate_s"] = _round(float(video["duration"]) / video["timescale"])
        mdat_cut = any(a["type"] == "mdat" and a["end"] > size for a in atoms)
        # "ok" only with a moov that has at least one track with a sample description (stsd) and chunk offsets
        # (stco/co64); an empty moov, garbage or nesting cut by the depth limit -> "unknown" (fragmented MP4 too)
        usable = bool(parsed) and any(t["entryType"] and t["maxChunkOffset"] >= 0 for t in parsed["tracks"])
        if not complete or mdat_cut or max_off >= size:
            damage = "truncated"
        elif usable:
            damage = "ok"
        if damage != "ok":
            res["duration_estimate_s"] = None
    elif stop == "gap":
        damage = "unknown"  # the middle of the file is not visible and the tail does not close it with a moov
    elif mdat or (stop == "notbox" and (rtmd or (is_rsv_name and _sniff_nals(head, 0)))):
        # no moov: interrupted recording (.RSV) or a cut file
        sony_rsv = bool(rtmd) or is_rsv_name
        declared_beyond = bool(mdat) and not mdat["open"] and mdat["end"] > size
        damage = "truncated" if declared_beyond and not sony_rsv else "no_moov"
    res["damage"] = damage

    # --- codec without moov (or a moov without a track description): parameters from rtmd, then NALs in mdat
    if not info or not info.get("codec"):
        if rtmd and rtmd["params"]:
            info = _codec_info(rtmd["params"]["codec"], rtmd["params"]["vps"], rtmd["params"]["sps"])
        if not info and data_start < len(head):
            info = _sniff_nals(head, rtmd["offset"] + rtmd["sampleSize"] if rtmd else data_start)
    if info:
        res["codec"] = info.get("codec") or None
        res["width"] = info.get("width") or None
        res["height"] = info.get("height") or None
        res["fps"] = _round(info.get("fps"))

    # --- whether this mode has been rebuilt without a reference clip in testing
    if sony["detected"]:
        mode = _match_mode(info, cam)
        sony["mode"] = mode["label"] if mode else None  # informative also for an unknown model
        rec = None
        if rtmd and not rtmd["params"]:
            rec = False  # rtmd without codec parameters: a reference clip is needed
        elif (mode and cam and cam in mode["models"] and rtmd and rtmd["params"]
              and (mode.get("audio_channels") is None or audio_channels == mode.get("audio_channels"))):
            rec = True
        # unknown (undeclared) model, or unknown audio for a mode that needs it -> None
        sony["recoverable_without_reference"] = rec
    return res


# ---------------------------------------------------------------- file access


def read_windows(path):
    """(head, tail, tail_start, size) for a regular file. Exactly two reads: first <= 4 MB and last <= 4 MB."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode):
        raise OSError("not a regular file")
    with open(path, "rb") as f:
        size = f.seek(0, os.SEEK_END)
        f.seek(0)
        head = f.read(min(size, WINDOW_BYTES))
        if len(head) != min(size, WINDOW_BYTES):
            raise OSError("file changed while reading")
        tail = None
        tail_start = size
        if size > WINDOW_BYTES:
            tail_start = max(WINDOW_BYTES, size - WINDOW_BYTES)
            f.seek(tail_start)
            tail = f.read(size - tail_start)
            if len(tail) != size - tail_start:
                raise OSError("file changed while reading")
    return head, tail, tail_start, size


def probe_path(path, model=None):
    """Check one file. Never raises: a read error or an unexpected byte layout gives damage "unknown"."""
    try:
        head, tail, tail_start, size = read_windows(path)
        return analyze_windows(head, tail, tail_start, size, name=os.path.basename(path), model=model)
    except Exception:
        return empty_result()


# ---------------------------------------------------------------- CLI

# Printed once, at the end, in text mode only, and only when a file is no_moov or truncated. Never in --json.
LAZACLIP_LINE = ("From the authors of this tool: Lazaclip, a paid Windows program for rebuilding interrupted Sony "
                 ".RSV recordings. https://rsv.aphexcoding.tech/?src=gh")

_DAMAGE_TEXT = {
    "ok": "file looks complete",
    "no_moov": "interrupted recording: the index (moov) is missing; the video data is usually still on the card",
    "truncated": "file is cut short: part of the index or of the video data is missing (e.g. an unfinished copy)",
    "unknown": "could not tell: not an MP4/MOV/RSV structure, or the structure lies outside the checked parts",
}

# sony.recoverable_without_reference -> sentence (the same wording as the checker on rsv.aphexcoding.tech)
VERDICT_TEXT = {
    True: "Lazaclip has rebuilt recordings from this camera and recording mode without a reference file in our tests.",
    False: "Lazaclip needs a reference clip (a short healthy recording from the same camera and settings).",
    None: "Not tested yet for this camera or recording mode.",
}


def _fmt_size(n):
    for unit, k in (("GB", 10 ** 9), ("MB", 10 ** 6), ("kB", 10 ** 3)):
        if n >= k:
            return "%.2f %s (%d bytes)" % (n / k, unit, n)
    return "%d bytes" % n


def _fmt_fps(fps):
    return ("%d" % fps) if isinstance(fps, int) else ("%g" % fps)


def _display_name(path):
    """File name only: a full path can contain the user's account name, so it is never printed."""
    return os.path.basename(os.path.normpath(path)) or path


def _dir_name(top):
    """Name of a directory given on the command line, also for ".", ".." or "../..": its own name, never a path."""
    return os.path.basename(os.path.abspath(top))


def _relative_name(top, path):
    """Name of a file found in a directory: from that directory down, e.g. CARD1/C0001.RSV (never "../")."""
    rel = os.path.relpath(path, top)
    name = _dir_name(top)
    return "/".join(([name] if name else []) + rel.split(os.sep))


def format_text(name, size, r):
    lines = [name, "  Size:        " + _fmt_size(size)]
    container = r["container"] + (" (brand %s)" % r["brand"] if r["brand"] else "")
    lines.append("  Container:   " + container)
    codec = r["codec"] or "unknown"
    if r["codec_tag"]:
        codec += " (%s)" % r["codec_tag"]
    lines.append("  Codec:       " + codec)
    lines.append("  Resolution:  " + ("%dx%d" % (r["width"], r["height"]) if r["width"] and r["height"] else "unknown"))
    lines.append("  Frame rate:  " + (_fmt_fps(r["fps"]) + " fps" if r["fps"] is not None else "unknown"))
    if r["duration_estimate_s"] is not None:
        lines.append("  Duration:    %s s" % r["duration_estimate_s"])
    lines.append("  Status:      %s - %s" % (r["damage"], _DAMAGE_TEXT[r["damage"]]))
    s = r["sony"]
    if s["detected"]:
        if s["model"]:
            model = "%s (%s)" % (s["model_name"], s["model"]) if s["model_name"] else s["model"]
            model += ", declared with --model" if s["model_source"] == "declared" else ", stored in the file"
        else:
            model = "unknown (not stored in the file; you can pass --model)"
        lines.append("  Sony:        yes; camera: " + model)
        if s["mode"]:
            lines.append("  Sony mode:   " + s["mode"])
        lines.append("  Verdict:     " + VERDICT_TEXT[s["recoverable_without_reference"]])
    else:
        lines.append("  Sony:        not detected")
    return "\n".join(lines)


def _is_rsv(name):
    return _RSV_NAME.search(name) is not None


def _expand(path, recursive):
    """(files, errors) for one command-line path. files: [(path, display name)]; errors: [(display name, reason)].
    Directories: *.RSV / *.rsv only, sorted; names are shown relative to the directory given."""
    if not os.path.isdir(path):
        return [(path, _display_name(path))], []
    found = []
    errors = []
    if recursive:
        def onerror(e):
            errors.append((_relative_name(path, e.filename) if e.filename else _dir_name(path) or "/",
                           e.strerror or "read error"))

        for root, dirs, files in os.walk(path, onerror=onerror):
            dirs.sort()
            found.extend((os.path.join(root, f), _relative_name(path, os.path.join(root, f)))
                         for f in sorted(files) if _is_rsv(f))
    else:
        try:
            names = sorted(os.listdir(path))
        except OSError as e:
            return [], [(_dir_name(path) or "/", e.strerror or "read error")]
        for f in names:
            p = os.path.join(path, f)
            if _is_rsv(f) and os.path.isfile(p):
                found.append((p, _relative_name(path, p)))
    return found, errors


def _build_parser():
    known = ", ".join(sorted(set(SONY_MODEL_NAMES.values()), key=str.lower))
    p = argparse.ArgumentParser(
        prog="rsv-inspect",
        description="Check Sony .RSV files (interrupted recordings) and MP4/MOV files. Read-only: reads only the "
                    "first and the last 4 MB of each file, changes nothing and sends nothing anywhere.")
    p.add_argument("paths", nargs="+", metavar="PATH", help="file or directory (directories: *.RSV files)")
    p.add_argument("--model", help='camera model when the file does not store it, e.g. "A7S III", "FX3" or a Sony '
                                   'code like ILCE-7SM3. Known names: ' + known)
    p.add_argument("--json", action="store_true", help="print results as JSON")
    p.add_argument("--recursive", "-r", action="store_true", help="also look for .RSV files in subdirectories")
    p.add_argument("--version", action="version", version="%(prog)s " + __version__)
    return p


def _safe_console():
    """Never fail on a file name the console cannot encode (e.g. a Windows code page): print "?" instead."""
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(errors="replace")
            except (ValueError, OSError):
                pass


def main(argv=None):
    _safe_console()
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.model is not None and normalize_model(args.model) is None:
        parser.error("unknown camera model %r; use a Sony code like ILCE-7SM3 or a name like \"A7S III\"" % args.model)

    exit_code = 0
    entries = []
    for path in args.paths:
        if not os.path.exists(path):
            print("rsv-inspect: error: %s: no such file or directory" % _display_name(path), file=sys.stderr)
            exit_code = 2
            continue
        files, errors = _expand(path, args.recursive)
        for name, reason in errors:
            print("rsv-inspect: error: cannot read directory %s: %s" % (name, reason), file=sys.stderr)
            exit_code = 2
        if not files and not errors and os.path.isdir(path):
            print("rsv-inspect: note: no .RSV files in %s%s" % (_dir_name(path) or "/", "" if args.recursive else
                                                                 " (use --recursive for subdirectories)"),
                  file=sys.stderr)
        for f, name in files:
            try:
                head, tail, tail_start, size = read_windows(f)
            except (OSError, ValueError) as e:
                reason = (e.strerror or "read error") if isinstance(e, OSError) else "read error"
                print("rsv-inspect: error: cannot read %s: %s" % (name, reason), file=sys.stderr)
                exit_code = 2
                entries.append({"file": name, "error": "cannot read file"})
                continue
            try:
                r = analyze_windows(head, tail, tail_start, size, name=os.path.basename(f), model=args.model)
            except Exception:
                r = empty_result()  # unexpected byte layout: same as probe_path
            entries.append({"file": name, "size_bytes": size, "result": r})

    if args.json:
        print(json.dumps(entries, indent=2))
    else:
        blocks = [format_text(e["file"], e["size_bytes"], e["result"]) for e in entries if "result" in e]
        if blocks:
            print("\n\n".join(blocks))
        if any(e.get("result", {}).get("damage") in ("no_moov", "truncated") for e in entries):
            print()
            print(LAZACLIP_LINE)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
