#!/usr/bin/env python3
"""Minimal futileviewer out-of-process JSON-RPC 2.0 plugin template.

Framing: `Content-Length: <bytes>\r\n\r\n<utf-8 json>` over stdin/stdout.
Supports bidirectional host services via `plugins/_sdk/futileviewer_host.py`:
- `host.sqlite.query` (hardened read-only SQLite + automatic WAL working copy + optional SQLCipher)
- `host.blob.decode`  (recursive BLOB decode chain)
- `host.timestamp.decode` (11-epoch + UUIDv1/v7 timestamp engine)

Copy this folder to build isolated plugins for:
- Berkeley DB (AGPL)
- ESE / Jet Blue via libesedb (LGPL)
- Realm via realm-core
- WeChat / QQ / WhatsApp key derivation helpers
- Per-App multi-DB correlation & timeline plugins
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "_sdk"))
from futileviewer_host import HostClient, read_message, write_message


def handle_request(req: dict):
    method = req.get("method")
    params = req.get("params") or {}
    host = HostClient(params)

    if method == "plugin.info":
        return {
            "id": "example-python-plugin",
            "version": "0.2.1",
            "capabilities": ["format.list_datasets", "format.read_rows", "timeline.extract"],
            "uses_host_services": ["host.sqlite.query", "host.blob.decode", "host.timestamp.decode"],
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
            ],
            "host_capabilities": sorted(host.capabilities),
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
