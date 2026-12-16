#!/usr/bin/env python3
"""Minimal ForensicDB Viewer out-of-process JSON-RPC 2.0 plugin template.

Framing: `Content-Length: <bytes>\r\n\r\n<utf-8 json>` over stdin/stdout.
Copy this folder to build isolated plugins for:
- Berkeley DB (AGPL)
- ESE / Jet Blue via libesedb (LGPL)
- Realm via realm-core
- WeChat / QQ / WhatsApp key derivation helpers
- Per-App multi-DB correlation & timeline plugins
"""

import json
import sys


def read_message():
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
    length = int(headers.get("content-length", "0"))
    if length <= 0:
        return None
    body = sys.stdin.buffer.read(length)
    return json.loads(body.decode("utf-8"))


def write_message(payload: dict):
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    header = f"Content-Length: {len(data)}\r\n\r\n".encode("ascii")
    sys.stdout.buffer.write(header)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def handle_request(req: dict):
    method = req.get("method")
    params = req.get("params") or {}
    if method == "plugin.info":
        return {
            "id": "example-python-plugin",
            "version": "0.1.0",
            "capabilities": ["format.list_datasets", "format.read_rows", "timeline.extract"],
        }
    if method == "format.list_datasets":
        return [{"id": "items", "name": "示例数据集", "row_count_estimate": 1}]
    if method == "format.read_rows":
        return {
            "rows": [
                {
                    "source_file": params.get("path", ""),
                    "format": "example",
                    "container": "items",
                    "key": "1",
                    "values": {"note": {"kind": "Text", "value": "hello from out-of-process plugin"}},
                    "timestamps": [],
                    "deleted_flag": "Live",
                    "raw_offset": None,
                }
            ]
        }
    raise ValueError(f"unsupported method: {method}")


def main():
    while True:
        req = read_message()
        if req is None:
            break
        req_id = req.get("id")
        try:
            result = handle_request(req)
            write_message({"jsonrpc": "2.0", "id": req_id, "result": result})
        except Exception as exc:
            write_message(
                {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32000, "message": str(exc)},
                }
            )


if __name__ == "__main__":
    main()
