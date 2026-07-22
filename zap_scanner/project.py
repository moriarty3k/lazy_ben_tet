from __future__ import annotations

import shutil
from pathlib import Path, PurePosixPath
from typing import List, Tuple

from .config import expand_path
from .helpers import die, safe_filename


def project_work_dir(base_or_work_dir: str, project: str) -> Path:
    """Resolve the actual per-project work dir under the configured ZAP folder."""
    if not base_or_work_dir:
        die("WORK_DIR is required. Put WORK_DIR in the shared .env file or pass --work-dir.")
    base = expand_path(base_or_work_dir).resolve()
    return (base / safe_filename(project)).resolve()


def host_path_to_zap_path(path: Path, work_dir_raw: str, zap_work_dir: str) -> str:
    """Map a host path under WORK_DIR to the path seen by ZAP, usually /zap/wrk/... in Docker."""
    host_root = expand_path(work_dir_raw).resolve()
    resolved = path.resolve()
    try:
        rel = resolved.relative_to(host_root)
    except ValueError:
        return str(resolved)

    return str(PurePosixPath(zap_work_dir.rstrip("/"), *rel.parts))


def default_zap_session_name(project: str, zap_work_dir: str = "/zap/wrk") -> str:
    """Store only the ZAP .session file in the shared ZAP work root, not in the project folder."""
    clean_project = safe_filename(project)
    return str(PurePosixPath(zap_work_dir.rstrip("/"), f"{clean_project}.session"))


def default_host_session_path(project: str, work_dir_raw: str) -> Path:
    """Return the host-side path that maps to /zap/wrk/<project>.session."""
    host_root = expand_path(work_dir_raw).resolve()
    return host_root / f"{safe_filename(project)}.session"


def zap_session_artifact_paths(project: str, work_dir_raw: str) -> List[Path]:
    """Return likely host-side ZAP session artifacts for safe project overwrite cleanup."""
    session_path = default_host_session_path(project, work_dir_raw)
    host_root = session_path.parent
    clean_project = safe_filename(project)

    candidates = [session_path]
    candidates.extend(host_root.glob(session_path.name + "*"))
    for suffix in [".data", ".properties", ".script", ".log", ".lck", ".tmp", ".backup"]:
        candidates.append(host_root / f"{clean_project}{suffix}")

    unique: List[Path] = []
    seen = set()
    for candidate in candidates:
        try:
            key = candidate.resolve()
        except FileNotFoundError:
            key = candidate.absolute()
        if key not in seen:
            seen.add(key)
            unique.append(candidate)
    return unique


def zap_session_exists(project: str, work_dir_raw: str) -> bool:
    """Check whether the default host-side ZAP session file exists."""
    return default_host_session_path(project, work_dir_raw).exists()


def project_file_paths(work_dir_raw: str, project: str) -> Tuple[Path, Path, Path, Path]:
    """Return project root and its managed subdirectories."""
    work_dir = project_work_dir(work_dir_raw, project)
    return work_dir, work_dir / "requests", work_dir / "exports", work_dir / "policies"


def create_project_dirs(work_dir_raw: str, project: str) -> Tuple[Path, Path, Path, Path]:
    """Create project root subdirectories and return them."""
    work_dir, requests_dir, exports_dir, policies_dir = project_file_paths(work_dir_raw, project)
    for directory in [requests_dir, exports_dir, policies_dir]:
        directory.mkdir(parents=True, exist_ok=True)
    return work_dir, requests_dir, exports_dir, policies_dir


def remove_project_files_and_session(work_dir_raw: str, project: str) -> None:
    """Delete the project folder and default ZAP session artifacts for an overwrite."""
    work_dir = project_work_dir(work_dir_raw, project)
    if work_dir.exists():
        shutil.rmtree(work_dir)

    for candidate in zap_session_artifact_paths(project, work_dir_raw):
        try:
            if candidate.is_dir():
                shutil.rmtree(candidate)
            elif candidate.exists():
                candidate.unlink()
        except FileNotFoundError:
            pass


def list_project_entries(work_dir_raw: str) -> List[Tuple[str, Path, bool]]:
    """Return project folders under WORK_DIR with default ZAP session existence."""
    root = expand_path(work_dir_raw).resolve()
    if not root.exists() or not root.is_dir():
        return []

    entries: List[Tuple[str, Path, bool]] = []
    for candidate in sorted(root.iterdir(), key=lambda p: p.name.lower()):
        if not candidate.is_dir():
            continue
        if not any((candidate / subdir).is_dir() for subdir in ("requests", "exports", "policies")):
            continue
        entries.append((candidate.name, candidate, zap_session_exists(candidate.name, work_dir_raw)))
    return entries


def print_project_list(work_dir_raw: str, current_project: str = "") -> None:
    """Print available projects under WORK_DIR."""
    root = expand_path(work_dir_raw).resolve()
    print(f"[+] Projects root: {root}")
    entries = list_project_entries(work_dir_raw)
    if not entries:
        print("[!] No projects found. Use: pn <name>")
        return

    print("[+] Available projects:")
    for idx, (name, path, has_session) in enumerate(entries, start=1):
        selected = " *" if name == current_project else ""
        session_state = "session: yes" if has_session else "session: no"
        print(f"    {idx}. {name}{selected} ({session_state}) - {path}")
