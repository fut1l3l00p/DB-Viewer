#!/usr/bin/env python3
"""WeChat iOS read-only semantic & timeline plugin (bidirectional JSON-RPC 2.0)."""

import datetime
import glob
import hashlib
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "_sdk"))
from futileviewer_host import HostClient, quote_ident, read_message, write_message

TZ_CN = datetime.timezone(datetime.timedelta(hours=8))


def fmt_unix(ts) -> str:
    try:
        v = float(ts)
        if v <= 0:
            return ""
        if v > 1e12:
            v /= 1000.0
        return datetime.datetime.fromtimestamp(v, TZ_CN).isoformat(timespec="seconds")
    except Exception:
        return ""


def _extract_str_from_decode_nodes(nodes) -> str:
    for node in nodes or []:
        if not isinstance(node, dict):
            continue
        summary = node.get("summary")
        decoder = node.get("decoder", "")
        if decoder == "utf8" and isinstance(summary, str) and summary.strip():
            return summary.strip()
        children = node.get("children") or []
        found = _extract_str_from_decode_nodes(children)
        if found:
            return found
    return ""


def decode_remark_hint(blob: bytes, host: HostClient) -> str:
    if not blob:
        return ""
    # Prefer Rust Core recursive BLOB/Protobuf decode chain when available.
    if host.has("host.blob.decode"):
        decoded_str = _extract_str_from_decode_nodes(host.decode_blob(blob, max_depth=3))
        if decoded_str:
            return decoded_str

    # Lightweight fallback: extract first readable UTF-8 length-delimited string from protobuf wire.
    i = 0
    while i + 2 < len(blob):
        tag = blob[i]
        i += 1
        wire = tag & 0x07
        if wire == 2:
            ln = blob[i]
            i += 1
            if 0 < ln <= len(blob) - i:
                try:
                    s = blob[i : i + ln].decode("utf-8")
                    if s.isprintable() and len(s.strip()) > 0:
                        return s.strip()
                except Exception:
                    pass
                i += ln
            else:
                break
        elif wire == 0:
            while i < len(blob) and (blob[i] & 0x80):
                i += 1
            i += 1
        else:
            break
    return ""


def load_contacts(base_dir: str, host: HostClient) -> dict:
    md5_map = {}
    contact_db = os.path.join(base_dir, "WCDB_Contact.sqlite")
    if not os.path.isfile(contact_db):
        return md5_map
    try:
        cols = [r[1] for r in host.sqlite_query(contact_db, "PRAGMA table_info(Friend)", limit=200)]
        if "userName" in cols:
            ucol = "userName"
        elif "UsrName" in cols:
            ucol = "UsrName"
        else:
            return md5_map
        has_remark = "dbContactRemark" in cols
        sql = f"SELECT {ucol}, dbContactRemark FROM Friend" if has_remark else f"SELECT {ucol}, NULL FROM Friend"
        for usr, remark_blob in host.sqlite_query(contact_db, sql, limit=20000):
            if not usr:
                continue
            md5 = hashlib.md5(str(usr).encode("utf-8")).hexdigest()
            nick = decode_remark_hint(remark_blob, host) if isinstance(remark_blob, (bytes, bytearray)) else ""
            md5_map[md5] = f"{nick} ({usr})" if nick and nick != usr else str(usr)
    except Exception:
        pass
    return md5_map


def extract_wechat(target_path: str, limit: int, host: HostClient) -> dict:
    base_dir = target_path if os.path.isdir(target_path) else os.path.dirname(os.path.abspath(target_path))
    contacts = load_contacts(base_dir, host)
    events = []

    # 1. Message databases: message_*.sqlite
    msg_dbs = sorted(glob.glob(os.path.join(base_dir, "message_*.sqlite")))
    if os.path.isfile(target_path) and target_path not in msg_dbs and os.path.basename(target_path).startswith("message_"):
        msg_dbs.insert(0, target_path)

    for db_path in msg_dbs:
        try:
            tables = [
                r[0]
                for r in host.sqlite_query(
                    db_path,
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Chat_%'",
                    limit=2000,
                )
            ]
            for tbl in tables:
                md5_hash = tbl.split("_", 1)[1] if "_" in tbl else tbl
                peer = contacts.get(md5_hash, f"chat:{md5_hash[:10]}")
                qtbl = quote_ident(tbl)
                cols = [r[1] for r in host.sqlite_query(db_path, f"PRAGMA table_info({qtbl})", limit=200)]
                if "CreateTime" not in cols or "Message" not in cols:
                    continue
                des_col = "Des" if "Des" in cols else "0"
                type_col = "Type" if "Type" in cols else "0"
                rows = host.sqlite_query(
                    db_path,
                    f"SELECT CreateTime, {des_col}, Message, {type_col} FROM {qtbl} ORDER BY CreateTime DESC LIMIT 500",
                    limit=500,
                )
                for ts, des, msg, mtype in rows:
                    direction = "发出" if des == 0 else "接收"
                    text = msg if isinstance(msg, str) else f"<blob {len(msg) if msg else 0}B>"
                    events.append(
                        {
                            "timestamp": fmt_unix(ts),
                            "raw_ts": ts or 0,
                            "source": os.path.basename(db_path),
                            "category": f"微信聊天 ({direction})",
                            "peer": peer,
                            "summary": text[:300],
                            "meta": f"type={mtype} table={tbl}",
                        }
                    )
        except Exception:
            pass

    # 2. Session abstract
    sess_db = os.path.join(base_dir, "session.db")
    if os.path.isfile(sess_db):
        try:
            cols = [r[1] for r in host.sqlite_query(sess_db, "PRAGMA table_info(SessionAbstract)", limit=200)]
            if "CreateTime" in cols:
                ucol = "UsrName" if "UsrName" in cols else ("username" if "username" in cols else "''")
                for ts, usr, unread in host.sqlite_query(
                    sess_db,
                    f"SELECT CreateTime, {ucol}, unreadcount FROM SessionAbstract ORDER BY CreateTime DESC LIMIT 200",
                    limit=200,
                ):
                    events.append(
                        {
                            "timestamp": fmt_unix(ts),
                            "raw_ts": ts or 0,
                            "source": "session.db",
                            "category": "微信会话摘要",
                            "peer": str(usr or ""),
                            "summary": f"未读数: {unread}",
                            "meta": "SessionAbstract",
                        }
                    )
        except Exception:
            pass

    # 3. Moments (wc005_008.db)
    wc_db = os.path.join(base_dir, "wc005_008.db")
    if os.path.isfile(wc_db):
        try:
            for tid, from_user, _buf in host.sqlite_query(
                wc_db,
                "SELECT Id, FromUser, length(Buffer) FROM MyWC_Timeline01 LIMIT 200",
                limit=200,
            ):
                events.append(
                    {
                        "timestamp": "",
                        "raw_ts": 0,
                        "source": "wc005_008.db",
                        "category": "微信朋友圈",
                        "peer": str(from_user or ""),
                        "summary": f"朋友圈动态 Id={tid}",
                        "meta": "MyWC_Timeline01",
                    }
                )
        except Exception:
            pass

    events.sort(key=lambda e: e.get("raw_ts") or 0, reverse=True)
    return {
        "plugin": "wechat-ios-timeline",
        "used_host_sqlite": host.used_host_sqlite,
        "contacts_loaded": len(contacts),
        "total_events": len(events),
        "events": events[:limit],
    }


def main():
    while True:
        req = read_message()
        if req is None:
            break
        rid = req.get("id")
        try:
            method = req.get("method")
            params = req.get("params") or {}
            host = HostClient(params)
            if method == "plugin.info":
                res = {
                    "id": "wechat-ios-timeline",
                    "version": "0.2.1",
                    "capabilities": ["timeline.extract"],
                    "uses_host_services": ["host.sqlite.query", "host.blob.decode"],
                }
            elif method in ("timeline.extract", "format.read_rows"):
                res = extract_wechat(params.get("path", ""), int(params.get("limit", 2000)), host)
            else:
                raise ValueError(f"unsupported method: {method}")
            write_message({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_message({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
