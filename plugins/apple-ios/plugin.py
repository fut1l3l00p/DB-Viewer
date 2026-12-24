#!/usr/bin/env python3
"""Apple iOS unified timeline plugin (bidirectional JSON-RPC 2.0, strictly read-only)."""

import datetime
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "_sdk"))
from futileviewer_host import HostClient, read_message, write_message

COCOA_EPOCH = 978307200
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))


def fmt_cocoa_auto(ts) -> tuple:
    try:
        v = float(ts)
        if v == 0:
            return ("", 0)
        if abs(v) > 1e14:
            v = v / 1e9  # iOS 11+ SMS nanoseconds since 2001
        unix = v + COCOA_EPOCH
        return (datetime.datetime.fromtimestamp(unix, TZ_CN).isoformat(timespec="seconds"), unix)
    except Exception:
        return ("", 0)


def collect_from_db(db_path: str, events: list, host: HostClient):
    try:
        tables = {
            r[0]
            for r in host.sqlite_query(
                db_path,
                "SELECT name FROM sqlite_master WHERE type='table'",
                limit=1000,
            )
        }
    except Exception:
        return

    src = os.path.basename(db_path)
    try:
        # Safari History.db
        if {"history_visits", "history_items"}.issubset(tables):
            for vt, url, title in host.sqlite_query(
                db_path,
                "SELECT v.visit_time, i.url, v.title FROM history_visits v LEFT JOIN history_items i ON v.history_item=i.id ORDER BY v.visit_time DESC LIMIT 500",
                limit=500,
            ):
                iso, unix = fmt_cocoa_auto(vt)
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": "Safari 访问", "peer": url or "", "summary": title or url or "", "meta": "history_visits"})

        # iOS SMS sms.db
        if {"message", "handle"}.issubset(tables):
            for dt, contact, is_me, text, svc in host.sqlite_query(
                db_path,
                "SELECT m.date, COALESCE(h.id,''), m.is_from_me, COALESCE(m.text,''), COALESCE(m.service,'') FROM message m LEFT JOIN handle h ON m.handle_id=h.ROWID ORDER BY m.date DESC LIMIT 500",
                limit=500,
            ):
                iso, unix = fmt_cocoa_auto(dt)
                direction = "发出" if is_me == 1 else "接收"
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": f"iOS 短信/{svc} ({direction})", "peer": contact, "summary": str(text)[:300], "meta": "sms.db"})

        # CallHistory.storedata
        if "ZCALLRECORD" in tables:
            for dt, addr, dur, orig in host.sqlite_query(
                db_path,
                "SELECT ZDATE, COALESCE(ZADDRESS,''), COALESCE(ZDURATION,0), COALESCE(ZORIGINATED,0) FROM ZCALLRECORD ORDER BY ZDATE DESC LIMIT 500",
                limit=500,
            ):
                iso, unix = fmt_cocoa_auto(dt)
                direction = "呼出" if orig == 1 else "呼入"
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": f"通话记录 ({direction})", "peer": addr, "summary": f"时长 {float(dur or 0):.0f}s", "meta": "ZCALLRECORD"})

        # Calendar.sqlitedb
        if "CalendarItem" in tables:
            for dt, summary, loc in host.sqlite_query(
                db_path,
                "SELECT start_date, COALESCE(summary,''), COALESCE(description,'') FROM CalendarItem ORDER BY start_date DESC LIMIT 300",
                limit=300,
            ):
                iso, unix = fmt_cocoa_auto(dt)
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": "日历日程", "peer": "", "summary": f"{summary} {loc}".strip()[:300], "meta": "CalendarItem"})

        # Photos.sqlite
        if "ZASSET" in tables:
            cols = {r[1] for r in host.sqlite_query(db_path, "PRAGMA table_info(ZASSET)", limit=300)}
            if "ZDATECREATED" in cols and "ZFILENAME" in cols:
                for dt, fname in host.sqlite_query(
                    db_path,
                    "SELECT ZDATECREATED, COALESCE(ZFILENAME,'') FROM ZASSET ORDER BY ZDATECREATED DESC LIMIT 300",
                    limit=300,
                ):
                    iso, unix = fmt_cocoa_auto(dt)
                    events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": "相册照片", "peer": "", "summary": fname, "meta": "ZASSET"})

        # interactionC.db
        if "ZINTERACTIONS" in tables:
            for dt, bundle, domain in host.sqlite_query(
                db_path,
                "SELECT ZSTARTDATE, COALESCE(ZBUNDLEID,''), COALESCE(ZDOMAINIDENTIFIER,'') FROM ZINTERACTIONS ORDER BY ZSTARTDATE DESC LIMIT 300",
                limit=300,
            ):
                iso, unix = fmt_cocoa_auto(dt)
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": "系统交互记录", "peer": bundle, "summary": domain, "meta": "ZINTERACTIONS"})
    except Exception:
        pass


def extract_apple_ios(target_path: str, limit: int, host: HostClient) -> dict:
    events = []
    scanned = 0
    if os.path.isfile(target_path):
        collect_from_db(target_path, events, host)
        scanned = 1
    elif os.path.isdir(target_path):
        for root, _dirs, files in os.walk(target_path):
            for fn in files:
                if fn.lower().endswith((".db", ".sqlite", ".sqlite3", ".sqlitedb", ".storedata")):
                    collect_from_db(os.path.join(root, fn), events, host)
                    scanned += 1
    events.sort(key=lambda e: e.get("raw_ts") or 0, reverse=True)
    return {
        "plugin": "apple-ios-timeline",
        "used_host_sqlite": host.used_host_sqlite,
        "scanned_dbs": scanned,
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
                    "id": "apple-ios-timeline",
                    "version": "0.2.1",
                    "capabilities": ["timeline.extract"],
                    "uses_host_services": ["host.sqlite.query"],
                }
            elif method in ("timeline.extract", "format.read_rows"):
                res = extract_apple_ios(params.get("path", ""), int(params.get("limit", 2000)), host)
            else:
                raise ValueError(f"unsupported method: {method}")
            write_message({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_message({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
