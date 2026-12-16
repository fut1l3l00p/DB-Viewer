#!/usr/bin/env python3
"""Android WeChat EnMicroMsg.db SQLCipher key-derivation helper plugin (JSON-RPC 2.0)."""

import hashlib
import json
import os
import re
import sys
import xml.etree.ElementTree as ET

NEW_WECHAT_FALLBACK_IMEI = "1234567890ABCDEF"


def derive_key(imei: str, uin: str) -> str:
    return hashlib.md5((imei + uin).encode("utf-8")).hexdigest()[:7]


def extract_uin_from_xml(xml_path: str) -> list:
    uins = []
    try:
        tree = ET.parse(xml_path)
        for elem in tree.getroot():
            name = elem.attrib.get("name", "")
            if name in ("default_uin", "_auth_uin"):
                val = elem.attrib.get("value") or (elem.text or "").strip()
                if val and val != "0":
                    uins.append((name, val))
    except Exception:
        pass
    return uins


def extract_imei_candidates_from_cfg(cfg_path: str) -> list:
    # Heuristic scan over Java-serialized CompatibleInfo.cfg for 14-16 char IMEI/MEID strings
    candidates = []
    try:
        with open(cfg_path, "rb") as f:
            data = f.read()
        for m in re.finditer(rb"[0-9a-fA-F]{14,16}", data):
            s = m.group(0).decode("ascii")
            if s not in candidates:
                candidates.append(s)
    except Exception:
        pass
    return candidates[:10]


def run_key_helper(params: dict) -> dict:
    uin_input = str(params.get("uin", "") or "").strip()
    imei_input = str(params.get("imei", "") or "").strip()
    target_path = str(params.get("path", "") or "").strip()

    uins = [("manual", uin_input)] if uin_input else []
    imeis = [("manual", imei_input)] if imei_input else []

    if target_path and os.path.exists(target_path):
        base_dir = target_path if os.path.isdir(target_path) else os.path.dirname(os.path.abspath(target_path))
        for root, _dirs, files in os.walk(base_dir):
            for fn in files:
                fp = os.path.join(root, fn)
                if fn == "system_config_prefs.xml" or fn == "auth_info_key_prefs.xml":
                    uins.extend(extract_uin_from_xml(fp))
                elif fn == "CompatibleInfo.cfg":
                    for cand in extract_imei_candidates_from_cfg(fp):
                        imeis.append(("CompatibleInfo.cfg", cand))

    events = []
    seen = set()
    for src_u, uin in uins:
        # 1. Newer WeChat (6.0+ fallback IMEI)
        k_new = derive_key(NEW_WECHAT_FALLBACK_IMEI, uin)
        if k_new not in seen:
            seen.add(k_new)
            events.append(
                {
                    "timestamp": "",
                    "source": src_u,
                    "category": "新版微信候选密钥 (6.0+)",
                    "peer": f"uin={uin}",
                    "summary": f"key = {k_new}  (MD5('{NEW_WECHAT_FALLBACK_IMEI}' + '{uin}')[:7])",
                    "meta": "SQLCipher v1/v3, page_size=1024",
                }
            )
        # 2. Older WeChat (IMEI + uin)
        for src_i, imei in imeis:
            k_old = derive_key(imei, uin)
            if k_old not in seen:
                seen.add(k_old)
                events.append(
                    {
                        "timestamp": "",
                        "source": f"{src_i}+{src_u}",
                        "category": "旧版微信候选密钥 (IMEI+uin)",
                        "peer": f"imei={imei} uin={uin}",
                        "summary": f"key = {k_old}  (MD5('{imei}' + '{uin}')[:7])",
                        "meta": "SQLCipher v1/v3, page_size=1024",
                    }
                )

    if not events:
        events.append(
            {
                "timestamp": "",
                "source": "wechat-android-key-helper",
                "category": "使用说明",
                "peer": "未找到 uin",
                "summary": "请指向包含 system_config_prefs.xml / CompatibleInfo.cfg 的 com.tencent.mm 目录，或在参数中传入 uin / imei。",
                "meta": "Android EnMicroMsg.db",
            }
        )

    return {
        "plugin": "wechat-android-key-helper",
        "total_events": len(events),
        "events": events,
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
                res = {"id": "wechat-android-key-helper", "version": "0.1.0", "capabilities": ["key.derive", "timeline.extract"]}
            elif method in ("key.derive", "timeline.extract", "format.read_rows"):
                res = run_key_helper(params)
            else:
                raise ValueError(f"unsupported method: {method}")
            write_msg({"jsonrpc": "2.0", "id": rid, "result": res})
        except Exception as exc:
            write_msg({"jsonrpc": "2.0", "id": rid, "error": {"code": -32000, "message": str(exc)}})


if __name__ == "__main__":
    main()
