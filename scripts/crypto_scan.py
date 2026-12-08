#!/usr/bin/env python3
"""Static cryptographic constant, key/IV candidate, and XOR/Base64 encoding scanner.

Python 3.9+ stdlib-only scanner loading assets/crypto-constants-table.json with
embedded fallback. Maps file offsets to PE/ELF section names and virtual addresses.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import struct
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_CRIBS = "http://,https://,This program,kernel32,ntdll,BEGIN PUBLIC KEY,MZ,ELF,flag,license"
STD_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
URL_B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"

FALLBACK_SIGNATURES: List[Dict[str, Any]] = [
    {
        "id": "AES-SBOX-FWD",
        "algorithm": "AES",
        "variant": "Forward S-box prefix (16B)",
        "kind": "bytes",
        "confidence": "exact",
        "hex": "637c777bf26b6fc53001672bfed7ab76",
    },
    {
        "id": "AES-SBOX-INV",
        "algorithm": "AES",
        "variant": "Inverse S-box prefix (16B)",
        "kind": "bytes",
        "confidence": "exact",
        "hex": "52096ad53036a538bf40a39e81f3d7fb",
    },
    {
        "id": "CHACHA20-SIGMA",
        "algorithm": "ChaCha20/Salsa20",
        "variant": "256-bit sigma constant",
        "kind": "bytes",
        "confidence": "exact",
        "hex": b"expand 32-byte k".hex(),
    },
    {
        "id": "TEA-DELTA-POS",
        "algorithm": "TEA/XTEA",
        "variant": "Golden ratio delta 0x9E3779B9",
        "kind": "u32",
        "confidence": "medium",
        "words": ["0x9e3779b9"],
    },
    {
        "id": "SHA256-IV",
        "algorithm": "SHA-256",
        "variant": "Initial hash values (H0..H7)",
        "kind": "u32_array",
        "confidence": "exact",
        "words": ["0x6a09e667", "0xbb67ae85", "0x3c6ef372", "0xa54ff53a"],
        "min_match_words": 4,
    },
    {
        "id": "CRC32-IEEE-POLY-REFL",
        "algorithm": "CRC32",
        "variant": "IEEE 802.3 reflected polynomial",
        "kind": "u32",
        "confidence": "medium",
        "words": ["0xedb88320"],
    },
]


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    ent = 0.0
    for c in counts:
        if c:
            p = c / n
            ent -= p * math.log2(p)
    return ent


def load_signature_table(table_path: Optional[str]) -> Tuple[List[Dict[str, Any]], str]:
    candidates: List[Path] = []
    if table_path:
        candidates.append(Path(table_path))
    else:
        candidates.append(Path(__file__).resolve().parent.parent / "assets" / "crypto-constants-table.json")
    for cand in candidates:
        if cand.is_file():
            obj = json.loads(cand.read_text(encoding="utf-8"))
            sigs = obj.get("signatures", [])
            if isinstance(sigs, list) and sigs:
                return sigs, str(cand)
    return FALLBACK_SIGNATURES, "embedded_fallback"


def parse_section_map(data: bytes) -> Tuple[int, List[Dict[str, Any]]]:
    """Return (image_base, sections) for PE or ELF to map file offsets to VA/RVA."""
    sections: List[Dict[str, Any]] = []
    if len(data) >= 64 and data[:2] == b"MZ":
        e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if e_lfanew + 24 <= len(data) and data[e_lfanew:e_lfanew + 4] == b"PE\x00\x00":
            _, num_sec, _, _, _, opt_sz, _ = struct.unpack_from("<HHIIIHH", data, e_lfanew + 4)
            opt_off = e_lfanew + 24
            if opt_off + 2 <= len(data):
                magic = struct.unpack_from("<H", data, opt_off)[0]
                is_64 = magic == 0x20B
                img_base = (
                    struct.unpack_from("<Q", data, opt_off + 24)[0]
                    if is_64 and opt_sz >= 32
                    else (struct.unpack_from("<I", data, opt_off + 28)[0] if opt_sz >= 32 else 0)
                )
                sec_off = opt_off + opt_sz
                for i in range(num_sec):
                    pos = sec_off + i * 40
                    if pos + 40 > len(data):
                        break
                    name = data[pos:pos + 8].split(b"\x00", 1)[0].decode("ascii", errors="replace")
                    vsize, va, rsize, roff, _, _, _, _, chars = struct.unpack_from("<IIIIIIHHI", data, pos + 8)
                    sec_data = data[roff:roff + rsize] if roff < len(data) and rsize > 0 else b""
                    sections.append({
                        "name": name,
                        "raw_start": roff,
                        "raw_end": roff + rsize,
                        "rva": va,
                        "va": img_base + va,
                        "is_exec": bool(chars & 0x20000000),
                        "entropy": shannon_entropy(sec_data),
                    })
                return img_base, sections
    elif len(data) >= 64 and data[:4] == b"\x7fELF":
        is_64 = data[4] == 2
        endian = "<" if data[5] == 1 else ">"
        if is_64:
            _, _, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                endian + "HHIQQQIHHHHHH", data, 16
            )
        else:
            _, _, _, _, _, e_shoff, _, _, _, _, e_shentsize, e_shnum, e_shstrndx = struct.unpack_from(
                endian + "HHIIIIIHHHHHH", data, 16
            )
        raw_secs = []
        for i in range(e_shnum):
            pos = e_shoff + i * e_shentsize
            if pos + e_shentsize > len(data):
                break
            if is_64:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(endian + "IIQQQQ", data, pos)
            else:
                sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size = struct.unpack_from(endian + "IIIIII", data, pos)
            raw_secs.append((sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size))
        shstr = b""
        if 0 <= e_shstrndx < len(raw_secs):
            _, _, _, _, so, ss = raw_secs[e_shstrndx]
            shstr = data[so:so + ss]
        for sh_name, sh_type, sh_flags, sh_addr, sh_offset, sh_size in raw_secs:
            if sh_type == 8 or sh_size == 0:
                continue
            end_n = shstr.find(b"\x00", sh_name) if shstr else -1
            name = shstr[sh_name:end_n].decode("ascii", errors="replace") if end_n != -1 else ""
            sec_data = data[sh_offset:sh_offset + sh_size] if sh_offset < len(data) else b""
            sections.append({
                "name": name or f"sec_0x{sh_offset:x}",
                "raw_start": sh_offset,
                "raw_end": sh_offset + sh_size,
                "rva": sh_addr,
                "va": sh_addr,
                "is_exec": bool(sh_flags & 0x4),
                "entropy": shannon_entropy(sec_data),
            })
        return 0, sections
    return 0, sections


def map_offset(offset: int, sections: List[Dict[str, Any]]) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    for s in sections:
        if s["raw_start"] <= offset < s["raw_end"]:
            delta = offset - s["raw_start"]
            return s["name"], f"0x{s['rva'] + delta:x}", f"0x{s['va'] + delta:x}"
    return None, None, None


def find_all(data: bytes, needle: bytes, limit: int) -> List[int]:
    hits: List[int] = []
    if not needle:
        return hits
    start = 0
    while len(hits) < limit:
        idx = data.find(needle, start)
        if idx == -1:
            break
        hits.append(idx)
        start = idx + max(1, len(needle))
    return hits


def scan_constants(
    data: bytes,
    signatures: List[Dict[str, Any]],
    sections: List[Dict[str, Any]],
    max_hits: int,
) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    seen: set = set()

    def record(sig: Dict[str, Any], offset: int, endian: str, conf: str, extra: str = "") -> None:
        key = (sig["id"], offset)
        if key in seen or len(hits) >= max_hits:
            return
        seen.add(key)
        sec_name, rva, va = map_offset(offset, sections)
        entry: Dict[str, Any] = {
            "id": sig["id"],
            "algorithm": sig["algorithm"],
            "variant": sig["variant"],
            "endianness": endian,
            "file_offset": f"0x{offset:x}",
            "rva": rva,
            "va": va,
            "section": sec_name,
            "confidence": conf,
        }
        if extra:
            entry["detail"] = extra
        hits.append(entry)

    per_sig_cap = max(4, max_hits // 4)
    for sig in signatures:
        if len(hits) >= max_hits:
            break
        kind = sig.get("kind")
        conf = sig.get("confidence", "high")
        if kind == "bytes":
            needle = bytes.fromhex(sig["hex"])
            found = find_all(data, needle, per_sig_cap)
            for off in found:
                record(sig, off, "bytes", conf)
            if not found and "prefix_hex" in sig:
                p_needle = bytes.fromhex(sig["prefix_hex"])
                for off in find_all(data, p_needle, per_sig_cap):
                    record(sig, off, "bytes", "partial", "prefix_match")
        elif kind in ("u32", "u64"):
            fmt_ch = "I" if kind == "u32" else "Q"
            val = int(sig["words"][0], 16)
            for end_ch, end_name in (("<", "little"), (">", "big")):
                needle = struct.pack(end_ch + fmt_ch, val)
                for off in find_all(data, needle, per_sig_cap):
                    record(sig, off, end_name, conf)
        elif kind in ("u32_array", "u64_array"):
            fmt_ch = "I" if kind == "u32_array" else "Q"
            words = [int(w, 16) for w in sig["words"]]
            min_w = min(len(words), int(sig.get("min_match_words", 4)))
            for end_ch, end_name in (("<", "little"), (">", "big")):
                needle = b"".join(struct.pack(end_ch + fmt_ch, w) for w in words[:min_w])
                for off in find_all(data, needle, per_sig_cap):
                    full_needle = b"".join(struct.pack(end_ch + fmt_ch, w) for w in words)
                    is_full = data[off:off + len(full_needle)] == full_needle
                    record(sig, off, end_name, conf if is_full else "high", "full_table" if is_full else f"matched_{min_w}_words")
        elif kind == "regex_bytes":
            pat_hex = sig["pattern_hex"]
            parts = []
            i = 0
            while i < len(pat_hex):
                if pat_hex[i:i + 2] == "..":
                    parts.append(b"..")
                    i += 2
                else:
                    bval = bytes.fromhex(pat_hex[i:i + 2])
                    parts.append(re.escape(bval))
                    i += 2
            regex = re.compile(b"".join(parts), re.DOTALL)
            for idx, m in enumerate(regex.finditer(data)):
                if idx >= per_sig_cap:
                    break
                record(sig, m.start(), "bytes", conf)

    hits.sort(key=lambda h: int(h["file_offset"], 16))
    return hits[:max_hits]


def scan_entropy_keys(data: bytes, sections: List[Dict[str, Any]], max_hits: int) -> List[Dict[str, Any]]:
    """Find isolated 16/24/32-byte high-entropy key/IV candidates in non-packed data regions."""
    regions: List[Tuple[int, int, str]] = []
    if sections:
        for s in sections:
            if s["is_exec"] or s["entropy"] > 7.2:
                continue
            start = max(0, s["raw_start"])
            end = min(len(data), s["raw_end"])
            if end - start >= 24:
                regions.append((start, end, s["name"]))
    else:
        if shannon_entropy(data[:1 << 20]) <= 7.2:
            regions.append((0, len(data), "raw"))

    candidates: List[Dict[str, Any]] = []
    seen_ranges: List[Tuple[int, int]] = []

    def overlaps(a: int, b: int) -> bool:
        return any(not (b <= s or a >= e) for s, e in seen_ranges)

    for reg_start, reg_end, sec_name in regions:
        for win_len, min_ent, min_uniq in ((32, 4.35, 22), (24, 4.10, 18), (16, 3.75, 13)):
            pos = reg_start
            while pos + win_len + 4 <= reg_end and len(candidates) < max_hits:
                if pos >= 4 and data[pos - 4:pos] == b"\x00\x00\x00\x00" and data[pos + win_len:pos + win_len + 4] == b"\x00\x00\x00\x00":
                    chunk = data[pos:pos + win_len]
                    # Reject printable ASCII text blocks and repeated nulls
                    if b"\x00\x00" not in chunk and not all(0x20 <= b <= 0x7E for b in chunk):
                        uniq = len(set(chunk))
                        if uniq >= min_uniq:
                            ent = shannon_entropy(chunk)
                            if ent >= min_ent and not overlaps(pos, pos + win_len):
                                seen_ranges.append((pos, pos + win_len))
                                _, rva, va = map_offset(pos, sections)
                                candidates.append({
                                    "length": win_len,
                                    "file_offset": f"0x{pos:x}",
                                    "rva": rva,
                                    "va": va,
                                    "section": sec_name,
                                    "entropy": round(ent, 4),
                                    "unique_bytes": uniq,
                                    "hex": chunk.hex(),
                                })
                                pos += win_len
                                continue
                pos += 4
    candidates.sort(key=lambda c: int(c["file_offset"], 16))
    return candidates[:max_hits]


def scan_xor_cribs(
    data: bytes,
    cribs: List[bytes],
    sections: List[Dict[str, Any]],
    max_hits: int,
) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    seen: set = set()

    # 1. Single-byte XOR (0x01..0xFF)
    for crib in cribs:
        if len(crib) < 3 or len(hits) >= max_hits:
            continue
        for k in range(1, 256):
            enc = bytes(b ^ k for b in crib)
            idx = data.find(enc)
            while idx != -1 and len(hits) < max_hits:
                if (idx, f"0x{k:02x}") not in seen:
                    seen.add((idx, f"0x{k:02x}"))
                    sec_name, rva, va = map_offset(idx, sections)
                    preview = bytes(b ^ k for b in data[idx:idx + min(48, len(data) - idx)])
                    hits.append({
                        "mode": "single_byte_xor",
                        "key_hex": f"0x{k:02x}",
                        "crib": crib.decode("ascii", errors="replace"),
                        "file_offset": f"0x{idx:x}",
                        "rva": rva,
                        "va": va,
                        "section": sec_name,
                        "decoded_preview": "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in preview),
                    })
                idx = data.find(enc, idx + len(enc))

    # 2. Repeating 2-byte and 4-byte XOR via differential invariant (b[i] ^ b[i+p])
    for period in (2, 4):
        if len(hits) >= max_hits:
            break
        diff_data = bytes(data[i] ^ data[i + period] for i in range(len(data) - period)) if len(data) <= 8 * 1024 * 1024 else None
        if diff_data is None:
            continue
        for crib in cribs:
            if len(crib) < period + 4 or len(hits) >= max_hits:
                continue
            diff_crib = bytes(crib[i] ^ crib[i + period] for i in range(len(crib) - period))
            idx = diff_data.find(diff_crib)
            while idx != -1 and len(hits) < max_hits:
                key = bytes(data[idx + j] ^ crib[j] for j in range(period))
                # Skip trivial all-zero or single-byte repeating keys
                if any(key) and len(set(key)) > 1:
                    # Verify entire crib
                    dec = bytes(data[idx + j] ^ key[j % period] for j in range(len(crib)))
                    if dec == crib and (idx, key.hex()) not in seen:
                        seen.add((idx, key.hex()))
                        sec_name, rva, va = map_offset(idx, sections)
                        preview = bytes(
                            data[idx + j] ^ key[j % period]
                            for j in range(min(48, len(data) - idx))
                        )
                        hits.append({
                            "mode": f"repeating_{period}b_xor",
                            "key_hex": "0x" + key.hex(),
                            "crib": crib.decode("ascii", errors="replace"),
                            "file_offset": f"0x{idx:x}",
                            "rva": rva,
                            "va": va,
                            "section": sec_name,
                            "decoded_preview": "".join(chr(b) if 0x20 <= b <= 0x7E else "." for b in preview),
                        })
                idx = diff_data.find(diff_crib, idx + 1)

    return hits[:max_hits]


def scan_custom_base64_alphabets(data: bytes, sections: List[Dict[str, Any]], max_hits: int) -> List[Dict[str, Any]]:
    hits: List[Dict[str, Any]] = []
    seen: set = set()
    # Look for contiguous 64-byte ASCII runs of 64 distinct base64-plausible chars
    pat = re.compile(rb"[A-Za-z0-9+/=_\-!@#$%^&*~`|?:;.,<>]{64}")
    for m in pat.finditer(data):
        if len(hits) >= max_hits:
            break
        s = m.group(0).decode("ascii")
        if len(set(s)) != 64:
            continue
        if s in (STD_B64, URL_B64) or s in seen:
            continue
        alnum_cnt = sum(c.isalnum() for c in s)
        if alnum_cnt < 58:
            continue
        seen.add(s)
        sec_name, rva, va = map_offset(m.start(), sections)
        hits.append({
            "alphabet": s,
            "file_offset": f"0x{m.start():x}",
            "rva": rva,
            "va": va,
            "section": sec_name,
        })
    return hits


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Static cryptographic constant, key/IV, and XOR/Base64 scanner.")
    parser.add_argument("target_path", help="Path to binary or blob to scan.")
    parser.add_argument("--json", dest="as_json", action="store_true", help="Emit JSON output (default).")
    parser.add_argument("--out", help="Write JSON output to file instead of stdout.")
    parser.add_argument("--table", help="Optional path to crypto-constants-table.json.")
    parser.add_argument("--entropy-keys", action="store_true", help="Scan data regions for isolated 16/24/32B high-entropy keys/IVs.")
    parser.add_argument("--xor-scan", action="store_true", help="Run bounded single-byte & repeating XOR crib scan and custom Base64 alphabet scan.")
    parser.add_argument("--cribs", default=DEFAULT_CRIBS, help="Comma-separated ASCII cribs for --xor-scan.")
    parser.add_argument("--max-bytes", type=int, default=67108864, help="Maximum bytes to read from target (default: 64 MiB).")
    parser.add_argument("--max-hits", type=int, default=100, help="Maximum hits per category (default: 100).")
    args = parser.parse_args(argv)

    target = Path(args.target_path)
    if not target.is_file():
        print(f"error: target file not found: {target}", file=sys.stderr)
        return 2

    try:
        full_size = target.stat().st_size
        with target.open("rb") as f:
            data = f.read(args.max_bytes)
        sha256 = hashlib.sha256(data).hexdigest() if full_size <= args.max_bytes else hashlib.sha256(target.read_bytes()).hexdigest()
        signatures, table_source = load_signature_table(args.table)
        _, sections = parse_section_map(data)

        const_hits = scan_constants(data, signatures, sections, args.max_hits)
        key_cands = scan_entropy_keys(data, sections, args.max_hits) if args.entropy_keys else []
        crib_list = [c.strip().encode("ascii", errors="ignore") for c in args.cribs.split(",") if c.strip()]
        xor_hits = scan_xor_cribs(data, crib_list, sections, args.max_hits) if args.xor_scan else []
        custom_b64 = scan_custom_base64_alphabets(data, sections, args.max_hits) if args.xor_scan else []
    except Exception as exc:
        print(f"error: crypto scan failed: {exc}", file=sys.stderr)
        return 1

    result = {
        "target_sha256": sha256,
        "file_size": full_size,
        "scanned_bytes": len(data),
        "truncated": full_size > args.max_bytes,
        "signature_table": table_source,
        "constant_hits": const_hits,
        "entropy_key_candidates": key_cands,
        "xor_crib_hits": xor_hits,
        "custom_alphabets": custom_b64,
    }
    output = json.dumps(result, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(output, encoding="utf-8")
    else:
        sys.stdout.write(output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
