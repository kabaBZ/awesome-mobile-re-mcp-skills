#!/usr/bin/env python3
"""Differential HTTP Packet Analyzer for Mobile API Signature Reconstruction.

Compares 2+ raw HTTP request files to isolate static constants, timestamps,
nonces, and candidate signature/encrypted fields.

Usage:
    python http_packet_differ.py req1.http req2.http [req3.http] [--json]

Exit Codes:
    0 - Packets compared successfully
    2 - Missing input file or fewer than 2 packets provided
    3 - Empty or unparseable HTTP capture file
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.parse


def _configure_utf8_stdio():
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")


class TriageError(Exception):
    def __init__(self, code, message, exit_code=2):
        super().__init__(message)
        self.code = code
        self.message = message
        self.exit_code = exit_code


def classify_value(val):
    v = str(val).strip()
    if not v:
        return "empty"
    if v.isdigit() and len(v) == 10 and v.startswith(("16", "17", "18", "19")):
        return "timestamp_unix_sec (10-digit)"
    if v.isdigit() and len(v) == 13 and v.startswith(("16", "17", "18", "19")):
        return "timestamp_unix_ms (13-digit)"
    if UUID_RE.match(v):
        return "uuid_v4_nonce"
    if HEX_RE.match(v):
        bits = len(v) * 4
        algo_map = {
            128: "hex_128bit (MD5 / HMAC-MD5 / AES-block)",
            160: "hex_160bit (SHA-1 / HMAC-SHA1)",
            256: "hex_256bit (SHA-256 / HMAC-SHA256 / SM3)",
            512: "hex_512bit (SHA-512 / HMAC-SHA512)",
        }
        return algo_map.get(bits, f"hex_{len(v)}chars ({bits}-bit)")
    if v.count(".") == 2 and v.startswith("eyJ"):
        return "jwt_token"
    if len(v) >= 24 and re.match(r"^[A-Za-z0-9+/_-]+={0,2}$", v):
        try:
            padded = v + "=" * ((4 - len(v) % 4) % 4)
            raw = base64.urlsafe_b64decode(padded.encode("ascii"))
            if len(raw) % 16 == 0:
                return f"base64_{len(raw)}B_block_aligned (likely AES/SM4 CBC/ECB)"
            return f"base64_{len(raw)}B (likely AES-GCM / Protobuf / custom)"
        except Exception:
            pass
    return "string_or_custom"


def parse_raw_http(text, source_name="<input>"):
    lines = text.strip().splitlines()
    if not lines:
        raise TriageError("EMPTY_HTTP_PACKET", f"HTTP capture file is empty: {source_name}", exit_code=3)

    first = lines[0].strip()
    parts = first.split()
    if len(parts) < 2 or not (parts[1].startswith("/") or parts[1].startswith("http")):
        raise TriageError("INVALID_HTTP_REQUEST_LINE", f"Malformed HTTP request line in {source_name}: {first[:60]}", exit_code=3)

    query = {}
    if "?" in parts[1]:
        qs = parts[1].split("?", 1)[1]
        query = {k: v[0] for k, v in urllib.parse.parse_qs(qs, keep_blank_values=True).items()}

    headers = {}
    body_start = len(lines)
    for idx, line in enumerate(lines[1:], start=1):
        if line.strip() == "":
            body_start = idx + 1
            break
        if ":" in line:
            k, v = line.split(":", 1)
            if k.strip().lower() not in ("content-length", "host", "connection", "accept-encoding"):
                headers[f"header:{k.strip()}"] = v.strip()

    raw_body = "\n".join(lines[body_start:]).strip()
    body = {}
    if raw_body:
        try:
            obj = json.loads(raw_body)
            if isinstance(obj, dict):
                body = {
                    f"json:{k}": json.dumps(v, ensure_ascii=False) if isinstance(v, (dict, list)) else str(v)
                    for k, v in obj.items()
                }
            else:
                body["body:json"] = json.dumps(obj, ensure_ascii=False)
        except Exception:
            if "=" in raw_body:
                body = {f"form:{k}": v[0] for k, v in urllib.parse.parse_qs(raw_body, keep_blank_values=True).items()}
            else:
                body["body:raw"] = raw_body

    merged = {}
    merged.update({f"query:{k}": v for k, v in query.items()})
    merged.update(headers)
    merged.update(body)
    return merged


def diff_packets(parsed_list):
    all_keys = sorted({k for p in parsed_list for k in p.keys()})
    constant_fields = {}
    dynamic_fields = {}

    for k in all_keys:
        vals = [p.get(k, "<MISSING>") for p in parsed_list]
        if len(set(vals)) == 1:
            constant_fields[k] = vals[0]
        else:
            sample = next((v for v in vals if v != "<MISSING>"), "")
            dynamic_fields[k] = {
                "classification": classify_value(sample),
                "samples": vals[:4],
            }

    return {
        "ok": True,
        "packet_count": len(parsed_list),
        "dynamic_field_count": len(dynamic_fields),
        "constant_field_count": len(constant_fields),
        "dynamic_fields": dynamic_fields,
        "constant_fields": constant_fields,
    }


def main():
    _configure_utf8_stdio()
    parser = argparse.ArgumentParser(description="Diff 2+ captured HTTP requests to isolate signature & nonce fields.")
    parser.add_argument("packets", nargs="*", help="2 or more raw HTTP request files")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    try:
        if len(args.packets) < 2:
            raise TriageError("INSUFFICIENT_PACKETS", "Provide at least 2 HTTP request files to compare.", exit_code=2)

        parsed = []
        for p in args.packets:
            if not os.path.isfile(p):
                raise TriageError("FILE_NOT_FOUND", f"HTTP packet file not found: {p}", exit_code=2)
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                parsed.append(parse_raw_http(f.read(), p))
        res = diff_packets(parsed)
    except TriageError as err:
        if args.json:
            print(json.dumps({"ok": False, "error_code": err.code, "error": err.message}, ensure_ascii=False, indent=2))
        else:
            print(f"[ERROR] ({err.code}) {err.message}", file=sys.stderr)
        raise SystemExit(err.exit_code)

    if args.json:
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return

    print(f"=== HTTP Differential Triage ({res['packet_count']} packets) ===")
    print(f"Dynamic Fields ({res['dynamic_field_count']}):")
    for k, info in res["dynamic_fields"].items():
        print(f"  [*] {k:28s} -> {info['classification']} | e.g. {info['samples'][0][:48]}")
    print(f"\nConstant Fields ({res['constant_field_count']}): {', '.join(res['constant_fields'].keys())}")


if __name__ == "__main__":
    main()
