from __future__ import annotations

import shutil
import subprocess
import tarfile
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from .helpers import eprint

IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
# Same path zap-docker.sh mounts to /home/zap/.ZAP/ — keeps installed add-ons
# pinned inside the repo so every start uses the exact add-ons on disk here.
ADDONS_DIR = Path(__file__).resolve().parent.parent / "zap_home"


def check_addon_updates() -> None:
    """Run ZAP's headless add-on update check against the shared add-ons dir, every run."""
    if not shutil.which("docker"):
        return  # ponytail: silently skip without docker; add a warning if that's ever wrong

    ADDONS_DIR.mkdir(parents=True, exist_ok=True)
    print("[+] Checking ZAP add-on updates...")
    result = subprocess.run([
        "docker", "run", "--rm", "-u", "zap",
        "-v", f"{ADDONS_DIR}:/home/zap/.ZAP/:rw",
        IMAGE, "zap.sh", "-cmd", "-silent", "-addonupdate",
    ])
    if result.returncode != 0:
        eprint("[!] Add-on update check failed; continuing.")


def export_addons(dest: Optional[Path] = None) -> Path:
    """Tar up every installed .zap add-on so it can be sideloaded elsewhere.

    ponytail: bundles every jar in plugin/, including superseded versions ZAP
    keeps around after updates (it only loads the highest version per add-on
    id at startup). Dedup by id+version if archive size ever becomes a problem.
    """
    plugin_dir = ADDONS_DIR / "plugin"
    zap_files = sorted(plugin_dir.glob("*.zap"))
    if not zap_files:
        raise RuntimeError(f"No .zap add-ons found in {plugin_dir}")

    dest = (dest or ADDONS_DIR.parent / f"zap-addons-{datetime.now():%Y%m%d-%H%M%S}.tar.gz").expanduser()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w:gz") as tar:
        for f in zap_files:
            tar.add(f, arcname=f.name)
    return dest


def load_addons(archive: Path, target_home: Optional[Path] = None) -> List[str]:
    """Sideload .zap add-ons from an export archive into a ZAP home's plugin dir.

    Pure filesystem: no ZAP API, no marketplace, no webswing install flow.
    ZAP picks these up from ~/.ZAP/plugin the next time it starts.
    """
    archive = archive.expanduser()
    if not archive.exists():
        raise RuntimeError(f"Archive not found: {archive}")

    target_plugin_dir = (target_home or ADDONS_DIR).expanduser() / "plugin"
    target_plugin_dir.mkdir(parents=True, exist_ok=True)

    loaded: List[str] = []
    with tarfile.open(archive, "r:*") as tar:
        for member in tar.getmembers():
            if not member.isfile() or not member.name.endswith(".zap"):
                continue
            member.name = Path(member.name).name  # flatten: block path traversal
            tar.extract(member, target_plugin_dir, filter="data")
            loaded.append(member.name)
    return loaded
