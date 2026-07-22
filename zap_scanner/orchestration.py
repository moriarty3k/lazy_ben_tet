from __future__ import annotations

import json
import re
import urllib.parse
from pathlib import Path
from typing import Optional

from .http_parser import PreparedRequest, RawHTTPRequest
from .policy import format_policy_for_meta
from .zap_client import ZapClient


def build_include_regex(full_url: str) -> str:
    """Include the whole scheme+host in context scope."""
    parsed = urllib.parse.urlsplit(full_url)
    if not parsed.scheme or not parsed.netloc:
        return ".*"
    host = re.escape(parsed.netloc)
    return rf"{re.escape(parsed.scheme)}://{host}.*"


def configure_scan_context_and_policy(
    zap: ZapClient,
    parsed: RawHTTPRequest,
    project: str,
    no_context: bool,
    context_id: Optional[str],
    policy_name: str,
) -> Optional[str]:
    """Create scan context when needed, validate policy, and apply scan options."""
    if not no_context and context_id is None:
        context_name = f"{project}-ctx"
        include_regex = build_include_regex(parsed.full_url)
        print(f"[+] Creating context: {context_name}")
        print(f"[+] Include regex: {include_regex}")
        context_id = zap.create_context(context_name, include_regex)
        print(f"[+] Context ID: {context_id}")

    if policy_name:
        zap.require_existing_policy(policy_name)
        print(f"[+] Using existing scan policy: {policy_name}")
    else:
        print("[+] Using ZAP default scan policy")
    zap.set_optional_ascan_options()
    return context_id


def start_active_scan(
    zap: ZapClient,
    parsed: RawHTTPRequest,
    policy_name: str,
    context_id: Optional[str],
) -> str:
    """Start a ZAP Active Scan for the prepared request."""
    print("[+] Starting Active Scan")
    scan_id = zap.start_scan(
        target_url=parsed.full_url,
        method=parsed.method,
        post_data=parsed.body,
        policy_name=policy_name,
        recurse=False,
        in_scope_only=False,
        context_id=context_id,
    )
    print(f"[+] Scan ID: {scan_id}")
    return scan_id


def write_scan_metadata(
    export_dir: Path,
    scan_id: str,
    project: str,
    prepared: PreparedRequest,
    policy_name: str,
    session_name: str,
) -> Path:
    """Write scan metadata shared by idle and one-shot modes."""
    scan_meta_path = export_dir / f"scan-{scan_id}-meta.json"
    scan_meta_path.write_text(json.dumps({
        "scanId": scan_id,
        "project": project,
        "targetUrl": prepared.parsed.full_url,
        "method": prepared.parsed.method,
        "policy": format_policy_for_meta(policy_name),
        "request": str(prepared.request_path),
        "requestCrlf": str(prepared.request_crlf_path),
        "bodyFile": str(prepared.body_path),
        "zapSession": session_name,
    }, indent=2), encoding="utf-8")
    return scan_meta_path
