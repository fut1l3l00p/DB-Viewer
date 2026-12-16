#!/usr/bin/env python3
"""Shared JSON-RPC 2.0 bidirectional stdio helper for ForensicDB Viewer plugins.

When invoked by ForensicDB Viewer v0.2.1+, plugins receive `_host_capabilities`
in request params and can invoke reverse `host.*` read-only services:
- `host.sqlite.query` (hardened read-only SQLite with automatic WAL working copy + optional SQLCipher)
- `host.blob.decode`  (recursive gzip/zlib/bplist/json/base64/protobuf decode chain)
- `host.timestamp.decode` (11-epoch + UUIDv1/v7 forensic timestamp engine)

When executed standalone (without host capabilities), `sqlite_query` gracefully
falls back to local read-only `sqlite3` so plugins remain easy to test offline.
"""

import json
import os
import sqlite3
import sys
import urllib.parse
from typing import Any, Dict, List, Optional, Tuple


def quote_ident(name: str) -> str:
    """Safely quote a SQLite identifier by doubling embedded double quotes."""
    return '"' + str(name).replace('"', '""') + '"'


def read_message() -> Optional[Dict[str, Any]]:
    headers: Dict[str, str] = {}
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


def write_message(payload: Dict[str, Any]) -> None:
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    header = f"Content-Length: {len(data)}\r\n\r\n".encode("ascii")
    sys.stdout.buffer.write(header)
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def _unwrap_cell(cell: Any) -> Any:
    if not isinstance(cell, dict):
        return cell
    kind = cell.get("kind")
    if kind == "Null":
        return None
    if kind in ("Int", "Float", "Text"):
        return cell.get("value")
    if kind == "BlobRef":
        val = cell.get("value") or {}
        preview_hex = val.get("preview_hex") or ""
        try:
            return bytes.fromhex(preview_hex)
        except Exception:
            return b""
    return cell.get("value")


def _open_local_ro(db_path: str) -> sqlite3.Connection:
    uri = (
        "file:"
        + urllib.parse.quote(os.path.abspath(db_path).replace("\\", "/"))
        + "?mode=ro&immutable=1"
    )
    return sqlite3.connect(uri, uri=True)


class HostClient:
    """Optional reverse-RPC client to ForensicDB Viewer's Rust Core host services."""

    def __init__(self, params: Optional[Dict[str, Any]] = None) -> None:
        caps = (params or {}).get("_host_capabilities") or []
        self.capabilities = set(caps) if isinstance(caps, list) else set()
        self._next_id = 1
        self.used_host_sqlite = False

    def has(self, capability: str) -> bool:
        return capability in self.capabilities

    def call(self, method: str, params: Dict[str, Any]) -> Any:
        req_id = f"host-{self._next_id}"
        self._next_id += 1
        write_message(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": method,
                "params": params,
            }
        )
        resp = read_message()
        if resp is None:
            raise RuntimeError(f"host closed stdin while awaiting response for {method}")
        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            msg = err.get("message", str(err)) if isinstance(err, dict) else str(err)
            raise RuntimeError(f"host rpc error ({method}): {msg}")
        return resp.get("result")

    def sqlite_query(
        self,
        db_path: str,
        sql: str,
        limit: int = 5000,
        max_blob_bytes: int = 65536,
        sqlcipher: Optional[Dict[str, Any]] = None,
    ) -> List[Tuple[Any, ...]]:
        """Execute a read-only SQL query via host (with automatic WAL replay) or local fallback."""
        if self.has("host.sqlite.query"):
            payload: Dict[str, Any] = {
                "path": os.path.abspath(db_path),
                "sql": sql,
                "limit": int(limit),
                "max_blob_bytes": int(max_blob_bytes),
            }
            if sqlcipher is not None:
                payload["sqlcipher"] = sqlcipher
            res = self.call("host.sqlite.query", payload) or {}
            self.used_host_sqlite = True
            rows = res.get("rows") or []
            out: List[Tuple[Any, ...]] = []
            for row in rows:
                cells = row.get("values", []) if isinstance(row, dict) else row
                out.append(tuple(_unwrap_cell(c) for c in cells))
            return out

        conn = _open_local_ro(db_path)
        try:
            cur = conn.execute(sql)
            return cur.fetchmany(limit)
        finally:
            conn.close()

    def decode_blob(self, data: bytes, max_depth: int = 4) -> List[Dict[str, Any]]:
        if not data or not self.has("host.blob.decode"):
            return []
        try:
            res = self.call(
                "host.blob.decode",
                {"hex": data.hex(), "max_depth": int(max_depth)},
            )
            return res if isinstance(res, list) else []
        except Exception:
            return []

    def decode_timestamp(
        self,
        value: Any,
        epoch: Optional[str] = None,
        field_hint: Optional[str] = None,
        format_hint: Optional[str] = None,
        tz_offset_secs: int = 28800,
    ) -> Optional[Dict[str, Any]]:
        if not self.has("host.timestamp.decode"):
            return None
        payload: Dict[str, Any] = {
            "value": value,
            "tz_offset_secs": int(tz_offset_secs),
        }
        if epoch is not None:
            payload["epoch"] = epoch
        if field_hint is not None:
            payload["field_hint"] = field_hint
        if format_hint is not None:
            payload["format_hint"] = format_hint
        try:
            res = self.call("host.timestamp.decode", payload)
            return res if isinstance(res, dict) else None
        except Exception:
            return None
