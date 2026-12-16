#!/usr/bin/env python3
"""Apple iOS unified timeline plugin (JSON-RPC 2.0 over stdio, strictly read-only)."""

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


def collect_from_db(db_path: str, events: list):
    try:
        conn = open_ro(db_path)
    except Exception:
        return
    try:
        tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        src = os.path.basename(db_path)

        # Safari History.db
        if {"history_visits", "history_items"}.issubset(tables):
            for vt, url, title in conn.execute(
                "SELECT v.visit_time, i.url, v.title FROM history_visits v LEFT JOIN history_items i ON v.history_item=i.id ORDER BY v.visit_time DESC LIMIT 500"
            ).fetchall():
                iso, unix = fmt_cocoa_auto(vt)
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": "Safari 访问", "peer": url or "", "summary": title or url or "", "meta": "history_visits"})

        # iOS SMS sms.db
        if {"message", "handle"}.issubset(tables):
            for dt, contact, is_me, text, svc in conn.execute(
                "SELECT m.date, COALESCE(h.id,''), m.is_from_me, COALESCE(m.text,''), COALESCE(m.service,'') FROM message m LEFT JOIN handle h ON m.handle_id=h.ROWID ORDER BY m.date DESC LIMIT 500"
            ).fetchall():
                iso, unix = fmt_cocoa_auto(dt)
                direction = "发出" if is_me == 1 else "接收"
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": f"iOS 短信/{svc} ({direction})", "peer": contact, "summary": text[:300], "meta": "sms.db"})

        # CallHistory.storedata
        if "ZCALLRECORD" in tables:
            for dt, addr, dur, orig in conn.execute(
                "SELECT ZDATE, COALESCE(ZADDRESS,''), COALESCE(ZDURATION,0), COALESCE(ZORIGINATED,0) FROM ZCALLRECORD ORDER BY ZDATE DESC LIMIT 500"
            ).fetchall():
                iso, unix = fmt_cocoa_auto(dt)
                direction = "呼出" if orig == 1 else "呼入"
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": f"通话记录 ({direction})", "peer": addr, "summary": f"时长 {dur:.0f}s", "meta": "ZCALLRECORD"})

        # Calendar.sqlitedb
        if "CalendarItem" in tables:
            for dt, summary, loc in conn.execute(
                "SELECT start_date, COALESCE(summary,''), COALESCE(description,'') FROM CalendarItem ORDER BY start_date DESC LIMIT 300"
            ).fetchall():
                iso, unix = fmt_cocoa_auto(dt)
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": "日历日程", "peer": "", "summary": f"{summary} {loc}".strip()[:300], "meta": "CalendarItem"})

        # Photos.sqlite
        if "ZASSET" in tables:
            cols = {r[1] for r in conn.execute("PRAGMA table_info(ZASSET)").fetchall()}
            if "ZDATECREATED" in cols and "ZFILENAME" in cols:
                for dt, fname in conn.execute(
                    "SELECT ZDATECREATED, COALESCE(ZFILENAME,'') FROM ZASSET ORDER BY ZDATECREATED DESC LIMIT 300"
                ).fetchall():
                    iso, unix = fmt_cocoa_auto(dt)
                    events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": "相册照片", "peer": "", "summary": fname, "meta": "ZASSET"})

        # interactionC.db
        if "ZINTERACTIONS" in tables:
            for dt, bundle, domain in conn.execute(
                "SELECT ZSTARTDATE, COALESCE(ZBUNDLEID,''), COALESCE(ZDOMAINIDENTIFIER,'') FROM ZINTERACTIONS ORDER BY ZSTARTDATE DESC LIMIT 300"
            ).fetchall():
                iso, unix = fmt_cocoa_auto(dt)
                events.append({"timestamp": iso, "raw_ts": unix, "source": src, "category": "系统交互记录", "peer": bundle, "summary": domain, "meta": "ZINTERACTIONS"})
    except Exception:
        pass
    finally:
        conn.close()


def extract_apple_ios(target_path: str, limit: int = 2000) -> dict:
    events = []
    scanned = 0
    if os.path.isfile(target_path):
        collect_from_db(target_path, events)
        scanned = 1
    elif os.path.isdir(target_path):
        for root, _dirs, files in os.walk(target_path):
            for fn in files:
                if fn.lower().endswith((".db", ".sqlite", ".sqlite3", ".sqlitedb", ".storedata")):
                    collect_from_db(os.path.join(root, fn), events)
                    scanned += 1
    events.sort(key=lambda e: e.get("raw_ts") or 0, reverse=True)
    return {
        "plugin": "apple-ios-timeline",
        "scanned_dbs": scanned,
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
                res = {"id": "apple-ios-timeline", "version": "0.1.0", "capabilities": ["timeline.extract"]}
            elif method in ("timeline.extract", "format.read_rows"):
                res = extract_apple_ios(params.get("path", ""), int(params.get("limit", 2000)))
            else:
                raise ValueError(f"unsupported method: {method}")
            write_msg({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_msg({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
