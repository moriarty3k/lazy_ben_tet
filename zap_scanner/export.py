from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List

from .zap_client import ZapClient


def extract_message_obj(data: Dict[str, Any]) -> Dict[str, Any]:
    """Normalize core/view/message output."""
    msg = data.get("message", data)
    if isinstance(msg, list):
        return msg[0] if msg else {}
    if isinstance(msg, dict):
        return msg
    return {}


def redact_sensitive(text: str) -> str:
    """Redact common secret headers/tokens in export copies."""
    patterns = [
        (r"(?im)^(Authorization:\s*Bearer\s+)[A-Za-z0-9._\-]+", r"\1[REDACTED]"),
        (r"(?im)^(Cookie:\s*).+", r"\1[REDACTED]"),
        (r"(?im)^(X-Api-Key:\s*).+", r"\1[REDACTED]"),
        (r"(?im)^(x-api-key:\s*).+", r"\1[REDACTED]"),
    ]
    for pattern, repl in patterns:
        text = re.sub(pattern, repl, text)
    return text


def export_scan_logs(zap: ZapClient, scan_id: str, export_dir: Path, base_url: str) -> None:
    """Export persisted scan traffic and alerts."""
    export_dir.mkdir(parents=True, exist_ok=True)

    print(f"[+] Exporting message IDs for scan {scan_id}")
    ids = zap.scan_message_ids(scan_id)
    ids_path = export_dir / f"scan-{scan_id}-ids.json"
    ids_path.write_text(json.dumps({"messagesIds": ids}, indent=2), encoding="utf-8")
    print(f"[+] Exportable persisted message count: {len(ids)}")

    full_messages: List[Dict[str, Any]] = []
    raw_blocks: List[str] = []
    access_lines: List[str] = []

    for idx, mid in enumerate(ids, start=1):
        if idx % 25 == 0 or idx == len(ids):
            print(f"[+] Fetching messages: {idx}/{len(ids)}")
        data = zap.message(mid)
        msg = extract_message_obj(data)
        full_messages.append(data)

        req_header = msg.get("requestHeader", "") or ""
        req_body = msg.get("requestBody", "") or ""
        res_header = msg.get("responseHeader", "") or ""
        res_body = msg.get("responseBody", "") or ""
        rtt = msg.get("rtt", "-")
        message_id = msg.get("id", mid)

        request_line = req_header.splitlines()[0] if req_header else "-"
        response_line = res_header.splitlines()[0] if res_header else "-"
        access_lines.append(f'id={message_id} rtt={rtt}ms "{request_line}" "{response_line}"')

        raw_blocks.append(
            "=" * 100 + "\n"
            f"ID: {message_id}\n"
            f"RTT: {rtt} ms\n\n"
            "----- REQUEST -----\n"
            f"{req_header}\n"
            f"{req_body}\n\n"
            "----- RESPONSE -----\n"
            f"{res_header}\n"
            f"{res_body}\n"
        )

    json_path = export_dir / f"scan-{scan_id}-http-log.json"
    json_path.write_text(json.dumps(full_messages, indent=2, ensure_ascii=False), encoding="utf-8")

    raw_path = export_dir / f"scan-{scan_id}-raw-http.log"
    raw_text = "\n".join(raw_blocks)
    raw_path.write_text(raw_text, encoding="utf-8")

    redacted_path = export_dir / f"scan-{scan_id}-raw-http-redacted.log"
    redacted_path.write_text(redact_sensitive(raw_text), encoding="utf-8")

    access_path = export_dir / f"scan-{scan_id}-access.log"
    access_path.write_text("\n".join(access_lines) + "\n", encoding="utf-8")

    alerts_data = zap.alerts(base_url)
    alerts_path = export_dir / f"scan-{scan_id}-alerts.json"
    alerts_path.write_text(json.dumps(alerts_data, indent=2, ensure_ascii=False), encoding="utf-8")

    try:
        report = zap.html_report()
        report_path = export_dir / f"scan-{scan_id}-report.html"
        report_path.write_bytes(report)
    except Exception as exc:
        print(f"[!] HTML report export skipped: {exc}")

    print("[+] Exported files:")
    for p in [ids_path, json_path, raw_path, redacted_path, access_path, alerts_path]:
        print(f"    {p}")
