#!/usr/bin/env python3
"""WhatsApp iOS read-only semantic & timeline plugin (JSON-RPC 2.0 over stdio)."""

import datetime
import json
import os
import sqlite3
import sys
import urllib.parse

COCOA_EPOCH = 978307200
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))


def open_ro(db_path: str) -> sqlite3.Connection:
    uri = "file:" + urllib.parse.quote(os.path.abspath(db_path).replace("\\", "/")) + "?mode=ro&immutable=1"
    return sqlite3.connect(uri, uri=True)


def fmt_cocoa(ts) -> tuple:
    try:
        v = float(ts)
        if v == 0:
            return ("", 0)
        unix = v + COCOA_EPOCH
        return (datetime.datetime.fromtimestamp(unix, TZ_CN).isoformat(timespec="seconds"), unix)
    except Exception:
        return ("", 0)


def extract_whatsapp(target_path: str, limit: int = 2000) -> dict:
    base_dir = target_path if os.path.isdir(target_path) else os.path.dirname(os.path.abspath(target_path))
    chat_db = target_path if (os.path.isfile(target_path) and "ChatStorage" in os.path.basename(target_path)) else os.path.join(base_dir, "ChatStorage.sqlite")
    if not os.path.isfile(chat_db):
        raise FileNotFoundError(f"ChatStorage.sqlite not found in {base_dir}")

    events = []
    conn = open_ro(chat_db)
    try:
        sql = """
        SELECT m.Z_PK, m.ZMESSAGEDATE, m.ZISFROMME, m.ZTEXT, m.ZMESSAGETYPE,
               COALESCE(s.ZPARTNERNAME, s.ZCONTACTJID, '') AS peer,
               COALESCE(s.ZCONTACTJID, '') AS jid
        FROM ZWAMESSAGE m
        LEFT JOIN ZWACHATSESSION s ON m.ZCHATSESSION = s.Z_PK
        ORDER BY m.ZMESSAGEDATE DESC
        LIMIT ?
        """
        for pk, mdate, is_me, text, mtype, peer, jid in conn.execute(sql, (limit,)).fetchall():
            iso, unix = fmt_cocoa(mdate)
            direction = "发出" if is_me == 1 else "接收"
            events.append(
                {
                    "timestamp": iso,
                    "raw_ts": unix,
                    "source": os.path.basename(chat_db),
                    "category": f"WhatsApp 消息 ({direction})",
                    "peer": peer or jid,
                    "summary": (text or f"<media/system type={mtype}>")[:300],
                    "meta": f"pk={pk} jid={jid}",
                }
            )

        # Group member changes
        try:
            for ch_date, gjid, mjid, ctype in conn.execute(
                "SELECT ZCHANGEDATE, ZGROUPJID, ZMEMBERJID, ZCHANGETYPE FROM ZWAGROUPMEMBERSCHANGE ORDER BY ZCHANGEDATE DESC LIMIT 200"
            ).fetchall():
                iso, unix = fmt_cocoa(ch_date)
                events.append(
                    {
                        "timestamp": iso,
                        "raw_ts": unix,
                        "source": os.path.basename(chat_db),
                        "category": "WhatsApp 群成员变更",
                        "peer": gjid or "",
                        "summary": f"成员 {mjid} 变更类型={ctype}",
                        "meta": "ZWAGROUPMEMBERSCHANGE",
                    }
                )
        except Exception:
            pass
    finally:
        conn.close()

    events.sort(key=lambda e: e.get("raw_ts") or 0, reverse=True)
    return {
        "plugin": "whatsapp-ios-timeline",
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
                res = {"id": "whatsapp-ios-timeline", "version": "0.1.0", "capabilities": ["timeline.extract"]}
            elif method in ("timeline.extract", "format.read_rows"):
                res = extract_whatsapp(params.get("path", ""), int(params.get("limit", 2000)))
            else:
                raise ValueError(f"unsupported method: {method}")
            write_msg({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_msg({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
