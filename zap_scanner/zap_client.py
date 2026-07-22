from __future__ import annotations

import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional

from .helpers import die


class ZapClient:
    """Tiny stdlib-only ZAP API client."""

    def __init__(self, base_url: str, api_key: str, timeout: int = 120):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key
        self.timeout = timeout

        self.no_proxy_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    def _url(self, path: str, params: Optional[Dict[str, Any]] = None) -> str:
        if not path.startswith("/"):
            path = "/" + path
        merged: Dict[str, Any] = {}
        if self.api_key:
            merged["apikey"] = self.api_key
        if params:
            merged.update(params)
        query = urllib.parse.urlencode(merged, doseq=True)
        return f"{self.base_url}{path}" + (f"?{query}" if query else "")

    def get_json(self, path: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[int] = None) -> Dict[str, Any]:
        """Call a JSON ZAP endpoint using GET query parameters."""
        url = self._url(path, params)
        req = urllib.request.Request(url, method="GET")
        try:
            with self.no_proxy_opener.open(req, timeout=timeout or self.timeout) as resp:
                body = resp.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", errors="replace")
            try:
                return json.loads(body)
            except json.JSONDecodeError:
                raise RuntimeError(f"ZAP HTTP {exc.code}: {body[:500]}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Cannot reach ZAP at {self.base_url}: {exc}") from exc

        try:
            return json.loads(body)
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"ZAP returned non-JSON response: {body[:500]}") from exc

    def get_bytes(self, path: str, params: Optional[Dict[str, Any]] = None, timeout: Optional[int] = None) -> bytes:
        """Call an OTHER endpoint and return bytes."""
        url = self._url(path, params)
        req = urllib.request.Request(url, method="GET")
        with self.no_proxy_opener.open(req, timeout=timeout or self.timeout) as resp:
            return resp.read()

    def version(self) -> str:
        data = self.get_json("/JSON/core/view/version/")
        return str(data.get("version", data))

    def new_session(self, session_name: str, overwrite: bool = True) -> Dict[str, Any]:
        return self.get_json("/JSON/core/action/newSession/", {
            "name": session_name,
            "overwrite": str(overwrite).lower(),
        })

    def load_session(self, session_name: str) -> Dict[str, Any]:
        return self.get_json("/JSON/core/action/loadSession/", {
            "name": session_name,
        })

    def save_session(self, session_name: str, overwrite: bool = True) -> Dict[str, Any]:
        return self.get_json("/JSON/core/action/saveSession/", {
            "name": session_name,
            "overwrite": str(overwrite).lower(),
        })

    def session_location(self) -> Dict[str, Any]:
        return self.get_json("/JSON/core/view/sessionLocation/")

    def send_raw_request(self, raw_request: str, follow_redirects: bool = False) -> Dict[str, Any]:
        return self.get_json("/JSON/core/action/sendRequest/", {
            "request": raw_request,
            "followRedirects": str(follow_redirects).lower(),
        }, timeout=180)

    def access_url(self, url: str, follow_redirects: bool = False) -> Dict[str, Any]:
        """Access a URL through ZAP so it is added to the Sites Tree before active scan."""
        return self.get_json("/JSON/core/action/accessUrl/", {
            "url": url,
            "followRedirects": str(follow_redirects).lower(),
        }, timeout=180)

    def create_context(self, context_name: str, include_regex: str) -> Optional[str]:
        data = self.get_json("/JSON/context/action/newContext/", {"contextName": context_name})
        context_id = str(data.get("contextId", "")) if isinstance(data, dict) else ""

        self.get_json("/JSON/context/action/includeInContext/", {
            "contextName": context_name,
            "regex": include_regex,
        })
        self.get_json("/JSON/context/action/setContextInScope/", {
            "contextName": context_name,
            "booleanInScope": "true",
        })
        return context_id or None

    def scan_policy_names(self) -> List[str]:
        """Return existing ZAP Active Scan policy names without creating anything."""
        data = self.get_json("/JSON/ascan/view/scanPolicyNames/")
        names = data.get("scanPolicyNames", []) if isinstance(data, dict) else []
        if isinstance(names, list):
            return [str(name) for name in names]
        if isinstance(names, str):
            return [names]
        return []

    def import_scan_policy(self, zap_visible_path: str) -> Dict[str, Any]:
        """Import an existing .policy file from a path readable by the ZAP process."""
        return self.get_json("/JSON/ascan/action/importScanPolicy/", {"path": zap_visible_path})

    def require_existing_policy(self, policy_name: str) -> None:
        """Fail if a requested policy does not already exist in ZAP."""
        if not policy_name:
            return
        names = self.scan_policy_names()
        if policy_name not in names:
            available = ", ".join(names) if names else "none returned by ZAP"
            die(f"Scan policy {policy_name!r} does not exist. Available policies: {available}")

    def set_optional_ascan_options(self) -> None:
        """Enable useful Active Scan options where supported by the running ZAP build."""
        optional_actions = [
            ("/JSON/ascan/action/setOptionPersistTemporaryMessages/", {"Boolean": "true"}),
            ("/JSON/ascan/action/setOptionInjectPluginIdInHeader/", {"Boolean": "true"}),
            ("/JSON/ascan/action/setOptionScanNullJsonValues/", {"Boolean": "true"}),
        ]
        for path, params in optional_actions:
            data = self.get_json(path, params)
            if data.get("code"):
                print(f"[!] Optional setting not applied: {path} -> {data.get('message', data)}")

    def start_scan(
        self,
        target_url: str,
        method: str,
        post_data: str,
        policy_name: Optional[str],
        recurse: bool,
        in_scope_only: bool,
        context_id: Optional[str],
    ) -> str:
        params: Dict[str, Any] = {
            "url": target_url,
            "recurse": str(recurse).lower(),
            "inScopeOnly": str(in_scope_only).lower(),
            "method": method,
        }
        if policy_name:
            params["scanPolicyName"] = policy_name
        if context_id:
            params["contextId"] = context_id
        if method.upper() != "HEAD" and post_data:
            params["postData"] = post_data

        data = self.get_json("/JSON/ascan/action/scan/", params, timeout=180)
        if data.get("code") == "url_not_found":
            print("[!] Target URL was not found in ZAP Sites Tree; seeding with core/action/accessUrl and retrying")
            seed_result = self.access_url(target_url, follow_redirects=False)
            if seed_result.get("code"):
                print(f"[!] accessUrl returned: {seed_result}")
            else:
                print(f"[+] Seeded Sites Tree with: {target_url}")
            data = self.get_json("/JSON/ascan/action/scan/", params, timeout=180)

        if data.get("code"):
            die(f"ZAP refused to start scan: {data}")
        scan_id = data.get("scan")
        if scan_id is None:
            die(f"No scan ID returned: {data}")
        return str(scan_id)

    def scan_status(self, scan_id: str) -> str:
        data = self.get_json("/JSON/ascan/view/status/", {"scanId": scan_id})
        return str(data.get("status", data))

    def wait_for_scan(self, scan_id: str, sleep_seconds: int = 5) -> None:
        while True:
            status = self.scan_status(scan_id)
            print(f"[+] Scan {scan_id}: {status}%")
            if status == "100":
                return
            time.sleep(sleep_seconds)

    def scan_message_ids(self, scan_id: str) -> List[str]:
        data = self.get_json("/JSON/ascan/view/messagesIds/", {"scanId": scan_id})
        ids = data.get("messagesIds", [])
        return [str(x) for x in ids]

    def message(self, message_id: str) -> Dict[str, Any]:
        data = self.get_json("/JSON/core/view/message/", {"id": message_id})
        return data

    def alerts(self, base_url: str) -> Dict[str, Any]:
        return self.get_json("/JSON/core/view/alerts/", {"baseurl": base_url})

    def html_report(self) -> bytes:
        return self.get_bytes("/OTHER/core/other/htmlreport/")
