from __future__ import annotations

import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .helpers import die, prompt


@dataclass
class RawHTTPRequest:
    method: str
    target: str
    http_version: str
    headers: Dict[str, str]
    body: str
    full_url: str
    host: str
    scheme: str


@dataclass
class PreparedRequest:
    """Normalized request artifacts ready for ZAP replay/scan."""
    request_path: Path
    request_crlf_path: Path
    body_path: Path
    fixed_raw: str
    parsed: RawHTTPRequest


def get_header_value(headers: Dict[str, str], name: str) -> str:
    """Return a header value using case-insensitive lookup."""
    wanted = name.lower()
    for header_name, value in headers.items():
        if header_name.lower() == wanted:
            return value.strip()
    return ""


def choose_http_scheme(default_scheme: str = "https") -> str:
    """Ask the operator which scheme to use for a relative Burp-style request target."""
    default_scheme = default_scheme if default_scheme in {"http", "https"} else "https"
    while True:
        value = prompt(
            "Request target is relative and no Origin/Referer scheme was found. Choose scheme",
            default_scheme,
            required=True,
        ).strip().lower()
        if value in {"http", "https"}:
            return value
        print("[!] Scheme must be either http or https")


def parse_request_headers(header_lines: List[str]) -> Dict[str, str]:
    """Parse request headers from lines after the request line."""
    headers: Dict[str, str] = {}
    for line in header_lines:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def infer_scheme_from_headers(headers: Dict[str, str]) -> Tuple[str, str]:
    """Infer http/https from Origin or Referer. Return (scheme, source_header)."""
    for header_name in ("Origin", "Referer"):
        value = get_header_value(headers, header_name)
        if not value:
            continue
        parsed = urllib.parse.urlsplit(value)
        if parsed.scheme in {"http", "https"}:
            return parsed.scheme, header_name
    return "", ""


def infer_host_from_headers(headers: Dict[str, str]) -> Tuple[str, str]:
    """Infer host from Host first, then Origin/Referer netloc."""
    host = get_header_value(headers, "Host")
    if host:
        return host, "Host"

    for header_name in ("Origin", "Referer"):
        value = get_header_value(headers, header_name)
        if not value:
            continue
        parsed = urllib.parse.urlsplit(value)
        if parsed.netloc:
            return parsed.netloc, header_name
    return "", ""


def absolutize_request_target(raw_lf: str, default_scheme: str = "https") -> Tuple[str, bool, str]:
    """
    Convert a Burp-style origin-form request line to ZAP-friendly absolute-form.

    Example:
      POST /api HTTP/1.1
    becomes:
      POST https://example.com/api HTTP/1.1

    Returns (normalized_lf_raw, changed, full_url).
    """
    if "\n\n" not in raw_lf:
        die("Raw request has no blank line between headers and body")

    head, body = raw_lf.split("\n\n", 1)
    header_lines = head.split("\n")
    if not header_lines or not header_lines[0].strip():
        die("Raw request is empty")

    parts = header_lines[0].split()
    if len(parts) < 3:
        die(f"Bad request line: {header_lines[0]!r}")

    method, target, http_version = parts[0].upper(), parts[1], parts[2]
    if target.startswith("http://") or target.startswith("https://"):
        return raw_lf, False, target

    headers = parse_request_headers(header_lines[1:])
    host, host_source = infer_host_from_headers(headers)
    if not host:
        die("Request line is relative and no Host, Origin, or Referer header is available to infer the host")

    scheme, scheme_source = infer_scheme_from_headers(headers)
    if not scheme:
        scheme = choose_http_scheme(default_scheme)
        scheme_source = "user choice"

    path_target = target if target.startswith("/") else f"/{target}"
    full_url = f"{scheme}://{host}{path_target}"
    header_lines[0] = f"{method} {full_url} {http_version}"

    print(f"[+] Rewrote relative request target for ZAP: {target} -> {full_url}")
    print(f"[+] Target host source: {host_source}; scheme source: {scheme_source}")

    return "\n".join(header_lines) + "\n\n" + body, True, full_url


def sync_content_length_header(head: str, body: str) -> Tuple[str, str]:
    """Return (updated_head, output_body) with Content-Length synced to body bytes."""
    lines = head.split("\n")
    if not lines:
        return head, body.rstrip("\n")

    output_body = body.rstrip("\n")
    body_len = len(output_body.encode("utf-8"))

    has_transfer_encoding = any(line.lower().startswith("transfer-encoding:") for line in lines[1:])
    if has_transfer_encoding:
        return head, output_body

    new_lines: List[str] = [lines[0]]
    replaced = False
    saw_content_length = False

    for line in lines[1:]:
        if line.lower().startswith("content-length:"):
            saw_content_length = True
            if not replaced:
                new_lines.append(f"Content-Length: {body_len}")
                replaced = True
            continue
        new_lines.append(line)

    if body_len > 0 and not saw_content_length:
        new_lines.append(f"Content-Length: {body_len}")

    return "\n".join(new_lines), output_body


def apply_header_policy(head: str) -> str:
    """Lowercase every header name; drop the Host header on HTTP/2, keep it otherwise.

    HTTP/2 requires lowercase field names and forbids a Host header (the
    :authority pseudo-header replaces it), so ZAP fails to scan an HTTP/2 request
    that still carries a Host header. HTTP/1.x keeps its Host header. Header
    values and the request line are left untouched.
    """
    lines = head.split("\n")
    if not lines:
        return head

    parts = lines[0].split()
    is_http2 = len(parts) >= 3 and parts[2].upper().startswith("HTTP/2")

    new_lines = [lines[0]]
    for line in lines[1:]:
        if ":" not in line:
            new_lines.append(line)
            continue
        name, value = line.split(":", 1)
        name = name.strip().lower()
        if is_http2 and name == "host":
            continue
        new_lines.append(f"{name}:{value}")
    return "\n".join(new_lines)


def normalize_request_to_crlf(src: Path, dst: Path, default_scheme: str = "https") -> str:
    """
    Normalize a raw HTTP request file:
      - Convert CRLF/CR line endings to LF internally.
      - Split at the first blank line.
      - Rewrite Burp-style relative request targets to absolute-form for ZAP.
      - Write headers with CRLF.
      - Keep body content, only trimming trailing newlines.
    """
    s = src.read_text(encoding="utf-8")
    s = s.replace("\r\n", "\n").replace("\r", "\n")

    if "\n\n" not in s:
        first_line = s.split("\n", 1)[0].strip()
        if len(first_line.split()) < 3:
            die(f"Bad request line: {first_line!r}")
        print(f"[+] {src} has no body separator; treating it as an empty-body request.")
        s = s.rstrip("\n") + "\n\n"

    s, _, _ = absolutize_request_target(s, default_scheme=default_scheme)
    head, body = s.split("\n\n", 1)
    head, body = sync_content_length_header(head, body)
    head = apply_header_policy(head)
    out = head.replace("\n", "\r\n") + "\r\n\r\n" + body
    dst.parent.mkdir(parents=True, exist_ok=True)
    dst.write_bytes(out.encode("utf-8"))
    return out


def parse_raw_http_request(raw: str, default_scheme: str = "https") -> RawHTTPRequest:
    """Parse method, target, headers, body, and final full URL from raw request text."""
    s = raw.replace("\r\n", "\n").replace("\r", "\n")
    if "\n\n" not in s:
        die("Raw request has no blank line between headers and body")

    head, body = s.split("\n\n", 1)
    header_lines = [line for line in head.split("\n") if line.strip()]
    if not header_lines:
        die("Raw request is empty")

    parts = header_lines[0].split()
    if len(parts) < 3:
        die(f"Bad request line: {header_lines[0]!r}")

    method, target, http_version = parts[0].upper(), parts[1], parts[2]

    headers: Dict[str, str] = {}
    for line in header_lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip()] = value.strip()

    host = ""
    for name, value in headers.items():
        if name.lower() == "host":
            host = value
            break

    if target.startswith("http://") or target.startswith("https://"):
        parsed = urllib.parse.urlsplit(target)
        scheme = parsed.scheme
        host = host or parsed.netloc
        full_url = target
    else:
        if not host:
            die("Request line is relative but Host header is missing")
        scheme = default_scheme
        full_url = f"{scheme}://{host}{target}"

    return RawHTTPRequest(
        method=method,
        target=target,
        http_version=http_version,
        headers=headers,
        body=body.rstrip("\n"),
        full_url=full_url,
        host=host,
        scheme=scheme,
    )


def write_body_file(req: RawHTTPRequest, path: Path) -> None:
    """Write request body to a separate file for scan postData reuse."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(req.body, encoding="utf-8")


def prepare_request_file(request_path: Path, default_scheme: str = "https") -> PreparedRequest:
    """Normalize a raw request file, parse it, and write its body artifact."""
    request_crlf_path = request_path.with_name(request_path.stem + "-crlf.txt")
    body_path = request_path.with_name(request_path.stem + "-body.txt")

    fixed_raw = normalize_request_to_crlf(request_path, request_crlf_path, default_scheme=default_scheme)
    parsed = parse_raw_http_request(fixed_raw, default_scheme=default_scheme)
    write_body_file(parsed, body_path)

    return PreparedRequest(
        request_path=request_path,
        request_crlf_path=request_crlf_path,
        body_path=body_path,
        fixed_raw=fixed_raw,
        parsed=parsed,
    )
