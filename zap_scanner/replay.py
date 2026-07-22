from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional, Tuple

from .http_parser import RawHTTPRequest
from .zap_client import ZapClient


def replay_through_zap_proxy(req: RawHTTPRequest, zap_proxy_url: str) -> Tuple[int, str]:
    """
    Replay the parsed request through ZAP as an HTTP proxy using urllib.

    This is equivalent to curl -k --proxy http://127.0.0.1:4444 ...
    It helps ZAP build the Sites Tree/history like normal proxied traffic.
    """
    proxy_handler = urllib.request.ProxyHandler({
        "http": zap_proxy_url,
        "https": zap_proxy_url,
    })
    ssl_ctx = ssl._create_unverified_context()
    https_handler = urllib.request.HTTPSHandler(context=ssl_ctx)
    opener = urllib.request.build_opener(proxy_handler, https_handler)

    headers = dict(req.headers)

    for h in list(headers):
        if h.lower() in {"content-length", "connection", "host", "accept-encoding"}:
            headers.pop(h, None)
    headers.setdefault("Accept-Encoding", "identity")

    body_bytes: Optional[bytes]
    if req.method == "HEAD" or not req.body:
        body_bytes = None
    else:
        body_bytes = req.body.encode("utf-8")

    request = urllib.request.Request(req.full_url, data=body_bytes, headers=headers, method=req.method)

    try:
        with opener.open(request, timeout=180) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return int(resp.status), body
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        return int(exc.code), body


def replay_request_into_history(
    zap: ZapClient,
    replay_mode: str,
    fixed_raw: str,
    parsed: RawHTTPRequest,
    exports_dir: Path,
    zap_proxy_url: str,
    fatal_on_error: bool = False,
    skip_warning: str = "[!] Replay skipped. Request must already be in ZAP history/sites tree.",
) -> bool:
    """Populate ZAP history using the configured replay mode."""
    if replay_mode == "api":
        print("[+] Sending raw request through ZAP API core/action/sendRequest")
        send_result = zap.send_raw_request(fixed_raw, follow_redirects=False)
        result_path = exports_dir / "sendRequest-result.json"
        result_path.write_text(json.dumps(send_result, indent=2, ensure_ascii=False), encoding="utf-8")
        print(f"[+] sendRequest result saved: {result_path}")
        if send_result.get("code"):
            message = f"sendRequest failed: {send_result}"
            if fatal_on_error:
                from .helpers import die
                die(message)
            print(f"[!] {message}")
            return False

        send_obj = send_result.get("sendRequest", send_result)
        if isinstance(send_obj, list) and send_obj:
            send_obj = send_obj[0]
        if isinstance(send_obj, dict):
            msg_id = send_obj.get("id") or send_obj.get("messageId") or "-"
            status = (send_obj.get("responseHeader") or "NO RESPONSE").splitlines()[0]
            print(f"[+] ZAP history message ID: {msg_id}")
            print(f"[+] Target response: {status}")
        return True

    if replay_mode == "proxy":
        print("[+] Replaying request through ZAP as proxy")
        status, body = replay_through_zap_proxy(parsed, zap_proxy_url)
        replay_path = exports_dir / "proxy-replay-response.txt"
        replay_path.write_text(body, encoding="utf-8")
        print(f"[+] Proxy replay target status: HTTP {status}")
        print(f"[+] Proxy replay response saved: {replay_path}")
        return True

    print(skip_warning)
    return True
