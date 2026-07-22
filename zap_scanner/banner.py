from __future__ import annotations

import os
import sys
import time
from typing import Tuple


def _load_banner_lines() -> Tuple[str, ...]:
    """Load banner lines from the repository `loading.txt` file if present.

    Returns an empty tuple when the file cannot be found or read.
    """
    try:
        base = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
        path = os.path.join(base, "loading.txt")
        with open(path, "r", encoding="utf-8") as fh:
            return tuple(line.rstrip("\n") for line in fh.readlines() if line.strip())
    except Exception:
        return tuple()


STARTUP_BANNER: Tuple[str, ...] = _load_banner_lines()

LOADING_STEPS: Tuple[str, ...] = (
    "loading config",
    "warming proxy replay",
    "checking scan controls",
    "ready",
)

DISABLE_BANNER_VALUES = {"1", "true", "yes", "on"}


def banner_is_disabled(disable_flag: bool = False) -> bool:
    """Return True when the startup banner should be skipped."""
    env_value = os.environ.get("ZAP_NO_BANNER", "").strip().lower()
    return disable_flag or env_value in DISABLE_BANNER_VALUES


def print_startup_banner(disable_flag: bool = False) -> None:
    """Print a startup ASCII loading screen."""
    if banner_is_disabled(disable_flag):
        return

    # If no startup banner lines are available, skip animated banner.
    if not STARTUP_BANNER:
        return

    subtitle = "[+] ZAP single-request scanner"
    if not sys.stdout.isatty():
        print("\n".join(STARTUP_BANNER), flush=True)
        print(f"{subtitle} :: loading complete", flush=True)
        return

    width = max(len(line) for line in STARTUP_BANNER)
    for reveal in range(0, width + 4, 4):
        frame = [line[:reveal].ljust(len(line)) for line in STARTUP_BANNER]
        print("\n".join(frame), flush=True)
        time.sleep(0.02)
        if reveal < width:
            sys.stdout.write(f"\033[{len(STARTUP_BANNER)}F")
            sys.stdout.flush()

    print("")
    bar_width = 24
    total_ticks = len(LOADING_STEPS) * 4
    for tick in range(total_ticks + 1):
        filled = int(bar_width * tick / total_ticks)
        bar = "#" * filled + "." * (bar_width - filled)
        step = LOADING_STEPS[min(tick // 4, len(LOADING_STEPS) - 1)]
        percent = int(100 * tick / total_ticks)
        print(f"\r[{bar}] {percent:3d}%  {step}", end="", flush=True)
        time.sleep(0.04)

    print(f"\n{subtitle}\n")
