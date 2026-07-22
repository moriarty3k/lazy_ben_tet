from __future__ import annotations

import shutil
from pathlib import Path
from typing import List, Optional

from .config import expand_path
from .helpers import die, prompt
from .project import host_path_to_zap_path
from .zap_client import ZapClient


def copy_policy_into_project(source_value: str, policies_dir: Path) -> Path:
    """Copy a .policy file into the project folder before importing it into ZAP."""
    source = expand_path(source_value).resolve()
    if not source.exists() or not source.is_file():
        die(f"Policy file does not exist: {source}")

    policies_dir.mkdir(parents=True, exist_ok=True)
    dest = policies_dir / source.name
    if source != dest.resolve():
        shutil.copy2(source, dest)
    return dest.resolve()


def format_policy_for_meta(policy_name: str) -> Optional[str]:
    """Represent default-policy scans cleanly in metadata."""
    return policy_name or None


def print_scan_policies(names: List[str]) -> None:
    """Print policies in a compact numbered list."""
    print("[+] Available ZAP scan policies:")
    print("    0. Use ZAP default policy")
    for idx, name in enumerate(names, start=1):
        print(f"    {idx}. {name}")


def import_policy_from_file(
    zap: ZapClient,
    source_value: str,
    policies_dir: Path,
    work_dir_raw: str,
    zap_work_dir: str,
) -> List[str]:
    """Copy a policy into the project folder, import it, and return newly seen policy names."""
    before = set(zap.scan_policy_names())
    copied_path = copy_policy_into_project(source_value, policies_dir)
    zap_visible_path = host_path_to_zap_path(copied_path, work_dir_raw, zap_work_dir)

    print(f"[+] Copied policy file: {copied_path}")
    print(f"[+] Importing policy from ZAP-visible path: {zap_visible_path}")
    data = zap.import_scan_policy(zap_visible_path)
    if data.get("code"):
        die(f"ZAP refused to import policy: {data}")

    after = zap.scan_policy_names()
    added = [name for name in after if name not in before]
    if added:
        print(f"[+] Imported policy name(s): {', '.join(added)}")
    else:
        print("[+] Policy import completed. No new policy name was returned by ZAP; choose from the current list.")
    return added


def choose_scan_policy_interactive(
    zap: ZapClient,
    current_policy: str = "",
    policies_dir: Optional[Path] = None,
    work_dir_raw: str = "",
    zap_work_dir: str = "/zap/wrk",
) -> str:
    """Choose an existing policy, import one, or clear back to the ZAP default policy."""
    while True:
        names = zap.scan_policy_names()
        print_scan_policies(names)
        default_choice = current_policy or "0"
        choice = prompt("Choose number/name, 'import <file.policy>', or 0 for default", default_choice).strip()

        if not choice or choice in {"0", "default", "none", "clear"}:
            print("[+] Policy cleared; scans will use ZAP's default policy.")
            return ""

        lowered = choice.lower()
        if lowered.startswith("import "):
            if policies_dir is None or not work_dir_raw:
                print("[!] Import needs a selected project so the policy can be copied into project/policies first.")
                continue
            source_value = choice.split(None, 1)[1].strip()
            imported = import_policy_from_file(zap, source_value, policies_dir, work_dir_raw, zap_work_dir)
            if len(imported) == 1:
                return imported[0]
            current_policy = ""
            continue

        if choice.isdigit():
            idx = int(choice)
            if 1 <= idx <= len(names):
                return names[idx - 1]
            print(f"[!] Invalid policy number: {choice}")
            continue

        if choice in names:
            return choice

        print(f"[!] Policy does not exist: {choice!r}. Choose an existing policy or import a .policy file.")


def resolve_cli_policy(
    zap: ZapClient,
    policy_name: str,
    import_policy_path: str,
    policies_dir: Path,
    work_dir_raw: str,
    zap_work_dir: str,
) -> str:
    """Resolve non-idle policy behavior without creating/removing policies."""
    policy_name = policy_name.strip()

    if import_policy_path:
        imported = import_policy_from_file(zap, import_policy_path, policies_dir, work_dir_raw, zap_work_dir)
        names = zap.scan_policy_names()
        if policy_name:
            if policy_name not in names:
                available = ", ".join(names) if names else "none returned by ZAP"
                die(f"Imported policy, but requested policy {policy_name!r} does not exist. Available policies: {available}")
            return policy_name
        if len(imported) == 1:
            return imported[0]
        return choose_scan_policy_interactive(zap, "", policies_dir, work_dir_raw, zap_work_dir)

    if policy_name:
        zap.require_existing_policy(policy_name)
        return policy_name

    return ""
