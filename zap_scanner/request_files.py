from __future__ import annotations

import re
from pathlib import Path
from typing import List, Optional

from .helpers import die, safe_filename


def validate_request_name(value: str) -> Optional[str]:
    """Validate a request file name before safe_filename can rewrite it."""
    raw = value.strip()
    if not raw:
        print("[!] Request name is required")
        return None
    if re.search(r"\s", raw):
        print("[!] Request name must not contain spaces or blank characters. Use '-' or '_' instead.")
        return None
    if "/" in raw or "\\" in raw:
        print("[!] Request name must be a file name only, not a path.")
        return None

    suffix = ""
    stem = raw
    if raw.lower().endswith(".txt"):
        suffix = ".txt"
        stem = raw[:-4]

    name = safe_filename(stem)
    if not name or name == "zap-project":
        print("[!] Request name must contain at least one valid character: A-Z, a-z, 0-9, dot, underscore, or dash")
        return None
    return name + (suffix or "")


def request_path_from_name(requests_dir: Path, request_name: str) -> Path:
    """Return the project-local request path for a validated request name."""
    clean_name = validate_request_name(request_name)
    if not clean_name:
        raise ValueError("invalid request name")
    path = requests_dir / clean_name
    if path.suffix == "":
        path = path.with_suffix(".txt")
    return path


def request_artifact_paths(request_path: Path) -> List[Path]:
    """Return raw request helper files managed for this request."""
    return [
        request_path,
        request_path.with_name(request_path.stem + "-crlf.txt"),
        request_path.with_name(request_path.stem + "-body.txt"),
    ]


def remove_request_artifacts(request_path: Path) -> None:
    """Delete the selected request and its generated helper files."""
    for candidate in request_artifact_paths(request_path):
        try:
            if candidate.exists():
                candidate.unlink()
        except FileNotFoundError:
            pass


def is_managed_request_file(path: Path) -> bool:
    """Return True for user-supplied raw request files, excluding generated helper files."""
    if not path.is_file() or path.suffix.lower() != ".txt":
        return False
    stem = path.stem.lower()
    return not (stem.endswith("-crlf") or stem.endswith("-body"))


def list_request_entries(requests_dir: Path) -> List[Path]:
    """Return raw request files in a project requests directory."""
    if not requests_dir.exists() or not requests_dir.is_dir():
        return []
    return sorted((p for p in requests_dir.iterdir() if is_managed_request_file(p)), key=lambda p: p.name.lower())


def read_multiline_request(destination: Path) -> None:
    """Ask the user to paste a raw HTTP request and save it."""
    print("Paste the raw HTTP request below. End with a line containing only EOF.")
    print("Example first line: POST https://example.com/api HTTP/1.1")
    lines: List[str] = []
    while True:
        try:
            line = input()
        except EOFError:
            break
        if line == "EOF":
            break
        lines.append(line)

    content = "\n".join(lines)
    content_lf = content.replace("\r\n", "\n").replace("\r", "\n")

    if not content_lf.strip():
        die("The pasted request is empty")

    if "\n\n" not in content_lf:
        first_line = content_lf.split("\n", 1)[0].strip()
        if len(first_line.split()) < 3:
            die(f"Bad request line: {first_line!r}")
        print("[+] No body separator found; treating request as an empty-body request.")
        content_lf = content_lf.rstrip("\n") + "\n\n"
    else:
        content_lf = content_lf.rstrip("\n") + "\n"

    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(content_lf, encoding="utf-8")
    print(f"[+] Wrote request: {destination}")


def resolve_request_path(input_value: str, work_dir: Path, project: str) -> Path:
    """Resolve the request path. If user gives a base name without suffix, add .txt."""
    if input_value:
        p = Path(input_value).expanduser()
        if not p.is_absolute():
            p = work_dir / p
    else:
        p = work_dir / "requests" / f"{project}-01.txt"

    if p.suffix == "":
        p = p.with_suffix(".txt")
    return p
