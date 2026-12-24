#!/usr/bin/env python3
"""WhatsApp iOS read-only semantic & timeline plugin (bidirectional JSON-RPC 2.0)."""

import datetime
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "_sdk"))
from futileviewer_host import HostClient, read_message, write_message

COCOA_EPOCH = 978307200
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))


def fmt_cocoa(ts) -> tuple:
    try:
        v = float(ts)
        if v == 0:
            return ("", 0)
        unix = v + COCOA_EPOCH
        return (datetime.datetime.fromtimestamp(unix, TZ_CN).isoformat(timespec="seconds"), unix)
    except Exception:
        return ("", 0)


def extract_whatsapp(target_path: str, limit: int, host: HostClient) -> dict:
    base_dir = target_path if os.path.isdir(target_path) else os.path.dirname(os.path.abspath(target_path))
    chat_db = (
        target_path
        if (os.path.isfile(target_path) and "ChatStorage" in os.path.basename(target_path))
        else os.path.join(base_dir, "ChatStorage.sqlite")
    )
    if not os.path.isfile(chat_db):
        raise FileNotFoundError(f"ChatStorage.sqlite not found in {base_dir}")

    safe_limit = max(1, min(int(limit), 50000))
    events = []
    sql = f"""
    SELECT m.Z_PK, m.ZMESSAGEDATE, m.ZISFROMME, m.ZTEXT, m.ZMESSAGETYPE,
           COALESCE(s.ZPARTNERNAME, s.ZCONTACTJID, '') AS peer,
           COALESCE(s.ZCONTACTJID, '') AS jid
    FROM ZWAMESSAGE m
    LEFT JOIN ZWACHATSESSION s ON m.ZCHATSESSION = s.Z_PK
    ORDER BY m.ZMESSAGEDATE DESC
    LIMIT {safe_limit}
    """
    for pk, mdate, is_me, text, mtype, peer, jid in host.sqlite_query(chat_db, sql, limit=safe_limit):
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
        for ch_date, gjid, mjid, ctype in host.sqlite_query(
            chat_db,
            "SELECT ZCHANGEDATE, ZGROUPJID, ZMEMBERJID, ZCHANGETYPE FROM ZWAGROUPMEMBERSCHANGE ORDER BY ZCHANGEDATE DESC LIMIT 200",
            limit=200,
        ):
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

    events.sort(key=lambda e: e.get("raw_ts") or 0, reverse=True)
    return {
        "plugin": "whatsapp-ios-timeline",
        "used_host_sqlite": host.used_host_sqlite,
        "total_events": len(events),
        "events": events[:safe_limit],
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
                    "id": "whatsapp-ios-timeline",
                    "version": "0.2.1",
                    "capabilities": ["timeline.extract"],
                    "uses_host_services": ["host.sqlite.query"],
                }
            elif method in ("timeline.extract", "format.read_rows"):
                res = extract_whatsapp(params.get("path", ""), int(params.get("limit", 2000)), host)
            else:
                raise ValueError(f"unsupported method: {method}")
            write_message({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_message({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
