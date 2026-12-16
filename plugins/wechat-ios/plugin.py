#!/usr/bin/env python3
"""WeChat iOS read-only semantic & timeline plugin (JSON-RPC 2.0 over stdio)."""

import datetime
import glob
import hashlib
import json
import os
import sqlite3
import sys
import urllib.parse

TZ_CN = datetime.timezone(datetime.timedelta(hours=8))


def open_ro(db_path: str) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(os.path.abspath(db_path).replace("\\", "/")) + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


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


def decode_remark_hint(blob: bytes) -> str:
    if not blob:
        return ""
    # Extract first readable UTF-8 length-delimited string from WCDB dbContactRemark protobuf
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


def load_contacts(base_dir: str) -> dict:
    md5_map = {}
    contact_db = os.path.join(base_dir, "WCDB_Contact.sqlite")
    if not os.path.isfile(contact_db):
        return md5_map
    conn = open_ro(contact_db)
    try:
        cols = [r[1] for r in conn.execute("PRAGMA table_info(Friend)").fetchall()]
        if "userName" in cols:
            ucol = "userName"
        elif "UsrName" in cols:
            ucol = "UsrName"
        else:
            return md5_map
        has_remark = "dbContactRemark" in cols
        sql = f"SELECT {ucol}, dbContactRemark FROM Friend" if has_remark else f"SELECT {ucol}, NULL FROM Friend"
        for usr, remark_blob in conn.execute(sql).fetchall():
            if not usr:
                continue
            md5 = hashlib.md5(usr.encode("utf-8")).hexdigest()
            nick = decode_remark_hint(remark_blob) if isinstance(remark_blob, (bytes, bytearray)) else ""
            md5_map[md5] = f"{nick} ({usr})" if nick and nick != usr else usr
    except Exception:
        pass
    finally:
        conn.close()
    return md5_map


def extract_wechat(target_path: str, limit: int = 2000) -> dict:
    base_dir = target_path if os.path.isdir(target_path) else os.path.dirname(os.path.abspath(target_path))
    contacts = load_contacts(base_dir)
    events = []

    # 1. Message databases: message_*.sqlite
    msg_dbs = sorted(glob.glob(os.path.join(base_dir, "message_*.sqlite")))
    if os.path.isfile(target_path) and target_path not in msg_dbs and os.path.basename(target_path).startswith("message_"):
        msg_dbs.insert(0, target_path)

    for db_path in msg_dbs:
        conn = open_ro(db_path)
        try:
            tables = [
                r[0]
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name LIKE 'Chat_%'"
                ).fetchall()
            ]
            for tbl in tables:
                md5_hash = tbl.split("_", 1)[1] if "_" in tbl else tbl
                peer = contacts.get(md5_hash, f"chat:{md5_hash[:10]}")
                cols = [r[1] for r in conn.execute(f'PRAGMA table_info("{tbl}")').fetchall()]
                if "CreateTime" not in cols or "Message" not in cols:
                    continue
                des_col = "Des" if "Des" in cols else "0"
                type_col = "Type" if "Type" in cols else "0"
                for ts, des, msg, mtype in conn.execute(
                    f'SELECT CreateTime, {des_col}, Message, {type_col} FROM "{tbl}" ORDER BY CreateTime DESC LIMIT 500'
                ).fetchall():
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
        finally:
            conn.close()

    # 2. Session abstract
    sess_db = os.path.join(base_dir, "session.db")
    if os.path.isfile(sess_db):
        conn = open_ro(sess_db)
        try:
            cols = [r[1] for r in conn.execute("PRAGMA table_info(SessionAbstract)").fetchall()]
            if "CreateTime" in cols:
                ucol = "UsrName" if "UsrName" in cols else ("username" if "username" in cols else "''")
                for ts, usr, unread in conn.execute(
                    f"SELECT CreateTime, {ucol}, unreadcount FROM SessionAbstract ORDER BY CreateTime DESC LIMIT 200"
                ).fetchall():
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
        finally:
            conn.close()

    # 3. Moments (wc005_008.db)
    wc_db = os.path.join(base_dir, "wc005_008.db")
    if os.path.isfile(wc_db):
        conn = open_ro(wc_db)
        try:
            for tid, from_user, _buf in conn.execute(
                "SELECT Id, FromUser, length(Buffer) FROM MyWC_Timeline01 LIMIT 200"
            ).fetchall():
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
        finally:
            conn.close()

    events.sort(key=lambda e: e.get("raw_ts") or 0, reverse=True)
    return {
        "plugin": "wechat-ios-timeline",
        "contacts_loaded": len(contacts),
        "total_events": len(events),
        "events": events[:limit],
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
                res = {"id": "wechat-ios-timeline", "version": "0.1.0", "capabilities": ["timeline.extract"]}
            elif method in ("timeline.extract", "format.read_rows"):
                res = extract_wechat(params.get("path", ""), int(params.get("limit", 2000)))
            else:
                raise ValueError(f"unsupported method: {method}")
            write_msg({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_msg({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
