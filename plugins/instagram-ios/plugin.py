#!/usr/bin/env python3
"""Instagram iOS read-only semantic & timeline plugin (bidirectional JSON-RPC 2.0)."""

import datetime
import os
import plistlib
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "_sdk"))
from futileviewer_host import HostClient, read_message, write_message

COCOA_EPOCH = 978307200
TZ_CN = datetime.timezone(datetime.timedelta(hours=8))


def normalize_ts(val) -> tuple:
    if isinstance(val, datetime.datetime):
        dt = val if val.tzinfo else val.replace(tzinfo=datetime.timezone.utc)
        dt_cn = dt.astimezone(TZ_CN)
        return (dt_cn.isoformat(timespec="seconds"), dt.timestamp())
    try:
        v = float(val)
    except Exception:
        return ("", 0)
    if v <= 0:
        return ("", 0)
    # Unix milliseconds
    if 1e12 <= v <= 2.5e12:
        unix = v / 1000.0
    # Unix seconds (2001..2040)
    elif 1e9 <= v <= 2.2e9:
        unix = v
    # Cocoa seconds (2001..2040 -> 0..1.2e9)
    elif 3e8 <= v <= 9.9e8:
        unix = v + COCOA_EPOCH
    else:
        return ("", 0)
    return (datetime.datetime.fromtimestamp(unix, TZ_CN).isoformat(timespec="seconds"), unix)


def parse_ig_plist(plist_path: str, events: list):
    with open(plist_path, "rb") as f:
        pl = plistlib.load(f)
    if not isinstance(pl, dict):
        return
    src = os.path.basename(plist_path)

    acct = pl.get("last-logged-in-account-dict")
    if isinstance(acct, dict):
        uname = acct.get("username", "")
        pk = pl.get("IGLastFocusedJarIdentifierKey", "")
        app_ver = pl.get("kUserDefaultActivityMonitorAppVersionKey", "")
        os_ver = pl.get("kUserDefaultActivityMonitorOsVersionKey", "")
        events.append(
            {
                "timestamp": "",
                "raw_ts": 0,
                "source": src,
                "category": "Instagram 登录账号",
                "peer": f"{uname} (pk={pk})",
                "summary": f"App={app_ver} iOS={os_ver} DeviceID={pl.get('kFBFamilyDeviceIDBackupKey', '')}",
                "meta": "last-logged-in-account-dict",
            }
        )

    ts_keys = [
        ("com.facebook.sdk:FBSDKSettingsInstallTimestamp", "应用安装时间"),
        ("mc_freshinstall_time", "全新安装时间"),
        ("bootstrap_last_updated_date_key", "配置引导更新"),
        ("last_app_did_enter_background_timestamp", "最近切入后台"),
        ("last_session_background_time", "最近会话结束"),
        ("last-device-log-time", "最近设备日志"),
        ("last_apns_push_token_successful_refresh", "APNs 推送令牌刷新"),
        ("connection-manager-last-timestamp", "最近网络连接"),
        ("auth_token_migration_last_ran_date_key", "认证令牌迁移"),
        ("mobile_config_device_last_sync_time", "设备配置同步"),
    ]
    for key, label in ts_keys:
        if key in pl:
            iso, unix = normalize_ts(pl[key])
            if iso:
                events.append(
                    {
                        "timestamp": iso,
                        "raw_ts": unix,
                        "source": src,
                        "category": "Instagram 活动记录",
                        "peer": label,
                        "summary": f"{key} = {pl[key]}",
                        "meta": "plist",
                    }
                )

    for key, val in pl.items():
        if key.endswith("_creation_timestamp") or key.startswith("last_offline_sync_"):
            iso, unix = normalize_ts(val)
            if iso:
                events.append(
                    {
                        "timestamp": iso,
                        "raw_ts": unix,
                        "source": src,
                        "category": "Instagram 数据库/同步时间",
                        "peer": key,
                        "summary": f"raw={val}",
                        "meta": "plist",
                    }
                )


def parse_ig_db(db_path: str, events: list, host: HostClient):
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
        if "_user_info" in tables:
            for row_id, fb_id in host.sqlite_query(
                db_path,
                "SELECT id, facebook_user_id FROM _user_info LIMIT 20",
                limit=20,
            ):
                events.append(
                    {
                        "timestamp": "",
                        "raw_ts": 0,
                        "source": src,
                        "category": "Instagram 用户映射",
                        "peer": f"fb_uid={fb_id}",
                        "summary": f"_user_info id={row_id}",
                        "meta": "_user_info",
                    }
                )

        if "notifications_feed_local_item" in tables:
            for nid, ts, ntype in host.sqlite_query(
                db_path,
                "SELECT notification_id, timestamp, notification_type FROM notifications_feed_local_item ORDER BY timestamp DESC LIMIT 300",
                limit=300,
            ):
                iso, unix = normalize_ts(ts)
                events.append(
                    {
                        "timestamp": iso,
                        "raw_ts": unix,
                        "source": src,
                        "category": "Instagram 通知记录",
                        "peer": str(nid),
                        "summary": f"notification_type={ntype}",
                        "meta": "notifications_feed_local_item",
                    }
                )

        if "direct_security_alert" in tables:
            for apk, ts, model, plat, loc in host.sqlite_query(
                db_path,
                "SELECT alert_pk, created_timestamp, COALESCE(model,''), COALESCE(platform,''), COALESCE(location,'') FROM direct_security_alert ORDER BY created_timestamp DESC LIMIT 200",
                limit=200,
            ):
                iso, unix = normalize_ts(ts)
                events.append(
                    {
                        "timestamp": iso,
                        "raw_ts": unix,
                        "source": src,
                        "category": "Instagram 安全登录告警",
                        "peer": f"{plat} {model}".strip(),
                        "summary": f"location={loc} pk={apk}",
                        "meta": "direct_security_alert",
                    }
                )
    except Exception:
        pass


def extract_instagram(target_path: str, limit: int, host: HostClient) -> dict:
    events = []
    files = []
    if os.path.isfile(target_path):
        files.append(target_path)
    elif os.path.isdir(target_path):
        for root, _dirs, fns in os.walk(target_path):
            for fn in fns:
                files.append(os.path.join(root, fn))

    for fp in files:
        low = fp.lower()
        if low.endswith(".plist"):
            try:
                parse_ig_plist(fp, events)
            except Exception:
                pass
        elif low.endswith((".db", ".sqlite", ".sqlite3")):
            parse_ig_db(fp, events, host)

    events.sort(key=lambda e: e.get("raw_ts") or 0, reverse=True)
    return {
        "plugin": "instagram-ios-timeline",
        "used_host_sqlite": host.used_host_sqlite,
        "scanned_files": len(files),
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
                    "id": "instagram-ios-timeline",
                    "version": "0.2.1",
                    "capabilities": ["timeline.extract"],
                    "uses_host_services": ["host.sqlite.query"],
                }
            elif method in ("timeline.extract", "format.read_rows"):
                res = extract_instagram(params.get("path", ""), int(params.get("limit", 1000)), host)
            else:
                raise ValueError(f"unsupported method: {method}")
            write_message({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_message({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
