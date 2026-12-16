#!/usr/bin/env python3
"""Read-only Realm (T-DB) binary structure & string/node extractor plugin (JSON-RPC 2.0)."""

import json
import math
import os
import struct
import sys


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


def parse_realm(file_path: str, limit: int = 1000) -> dict:
    with open(file_path, "rb") as f:
        data = f.read()
    size = len(data)
    if size < 24:
        raise ValueError("File too small to be a Realm database")

    magic = data[16:20]
    if magic != b"T-DB":
        ent = shannon_entropy(data[:4096])
        return {
            "plugin": "realm-format-plugin",
            "encrypted_or_unknown": True,
            "entropy": round(ent, 3),
            "message": f"未检测到明文 T-DB 魔数（头部熵值 {ent:.2f}），疑似 AES-256 加密 Realm 文件（需提供 64 字节密钥）",
            "header": None,
            "nodes": [],
            "events": [
                {
                    "timestamp": "",
                    "source": os.path.basename(file_path),
                    "category": "Realm 加密提示",
                    "peer": "encrypted_realm",
                    "summary": f"熵值 {ent:.2f}，文件大小 {size} B，未发现明文 T-DB 文件头",
                    "meta": "offset=0x0",
                }
            ],
        }

    top_ref_0, top_ref_1 = struct.unpack_from("<QQ", data, 0)
    fmt_ver_0, fmt_ver_1 = data[20], data[21]
    flags = data[23]
    active_slot = flags & 1
    active_top_ref = top_ref_1 if active_slot else top_ref_0

    # Walk Realm `AAAA` array nodes (each starts with 4-byte 'AAAA' + 4-byte flags/size header)
    nodes = []
    pos = 24
    while pos + 8 <= size and len(nodes) < limit:
        idx = data.find(b"AAAA", pos)
        if idx == -1 or idx + 8 > size:
            break
        node_flags = data[idx + 4]
        elem_count = (data[idx + 5] << 16) | (data[idx + 6] << 8) | data[idx + 7]
        has_refs = bool(node_flags & 0x40)
        is_inner = bool(node_flags & 0x80)
        width_code = (node_flags >> 3) & 0x07
        next_idx = data.find(b"AAAA", idx + 8)
        payload_end = next_idx if next_idx != -1 else min(idx + 512, size)
        payload = data[idx + 8 : min(payload_end, idx + 8 + 256)]

        # Extract printable UTF-8 / ASCII strings from node payload
        strings = []
        cur = bytearray()
        for b in payload:
            if 0x20 <= b <= 0x7E:
                cur.append(b)
            else:
                if len(cur) >= 3:
                    strings.append(cur.decode("ascii", errors="ignore"))
                cur.clear()
        if len(cur) >= 3:
            strings.append(cur.decode("ascii", errors="ignore"))

        preview = " | ".join(strings[:6]) if strings else f"binary ({len(payload)} B)"
        nodes.append(
            {
                "offset": idx,
                "flags": f"0x{node_flags:02x}",
                "elem_count": elem_count,
                "has_refs": has_refs,
                "is_inner": is_inner,
                "width_code": width_code,
                "preview": preview[:240],
            }
        )
        pos = idx + 8

    events = [
        {
            "timestamp": "",
            "source": os.path.basename(file_path),
            "category": f"Realm 节点 ({'Refs' if n['has_refs'] else 'Data'})",
            "peer": f"offset=0x{n['offset']:x}",
            "summary": n["preview"],
            "meta": f"elems={n['elem_count']} flags={n['flags']}",
        }
        for n in nodes
    ]

    return {
        "plugin": "realm-format-plugin",
        "encrypted_or_unknown": False,
        "header": {
            "magic": "T-DB",
            "format_version": [fmt_ver_0, fmt_ver_1],
            "active_slot": active_slot,
            "active_top_ref": active_top_ref,
            "file_size": size,
        },
        "total_nodes": len(nodes),
        "events": events,
    }


def read_msg():
    headers = {}
    while True:
        line = sys.stdin.buffer.readline()
        if not line:
            return None
        text = line.decode("ascii", errors="replace").strip()
        if text == "":
            break
        if ":" in text:
            k, v = text.split(":", 1)
            headers[k.strip().lower()] = v.strip()
    n = int(headers.get("content-length", "0"))
    return json.loads(sys.stdin.buffer.read(n).decode("utf-8")) if n > 0 else None


def write_msg(obj):
    body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
    sys.stdout.buffer.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body)
    sys.stdout.buffer.flush()


def main():
    while True:
        req = read_msg()
        if req is None:
            break
        rid = req.get("id")
        try:
            method = req.get("method")
            params = req.get("params") or {}
            if method == "plugin.info":
                res = {"id": "realm-format-plugin", "version": "0.1.0", "capabilities": ["format.read_rows", "timeline.extract"]}
            elif method in ("format.read_rows", "timeline.extract"):
                res = parse_realm(params.get("path", ""), int(params.get("limit", 1000)))
            else:
                raise ValueError(f"unsupported method: {method}")
            write_msg({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_msg({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
