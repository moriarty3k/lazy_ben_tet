from __future__ import annotations

import re
import sys
from typing import Optional


def eprint(*args: object) -> None:
    """Print to stderr."""
    print(*args, file=sys.stderr)


def die(message: str, code: int = 1) -> None:
    """Exit with a readable error."""
    eprint(f"[!] {message}")
    raise SystemExit(code)


def prompt(text: str, default: Optional[str] = None, required: bool = False) -> str:
    """Prompt user input with an optional default."""
    if default:
        shown = f"{text} [{default}]: "
    else:
        shown = f"{text}: "

    while True:
        value = input(shown).strip()
        if not value and default is not None:
            value = default
        if value or not required:
            return value
        print("Value is required.")


def yn_prompt(text: str, default: bool = True) -> bool:
    """Prompt a yes/no value."""
    suffix = "Y/n" if default else "y/N"
    ans = input(f"{text} [{suffix}]: ").strip().lower()
    if not ans:
        return default
    return ans in {"y", "yes", "1", "true", "t"}


def safe_filename(value: str) -> str:
    """Create a filesystem-safe-ish name from user text."""
    value = value.strip().replace(" ", "-")
    value = re.sub(r"[^A-Za-z0-9._-]+", "-", value)
    value = re.sub(r"-+", "-", value).strip("-")
    return value or "zap-project"


def validate_project_name(value: str) -> Optional[str]:
    """Validate a project name before safe_filename can rewrite it."""
    raw = value.strip()
    if not raw:
        print("[!] Project name is required")
        return None
    if re.search(r"\s", raw):
        print("[!] Project name must not contain spaces or blank characters. Use '-' or '_' instead.")
        return None

    project = safe_filename(raw)
    if not project or project == "zap-project":
        print("[!] Project name must contain at least one valid character: A-Z, a-z, 0-9, dot, underscore, or dash")
        return None
    return project
