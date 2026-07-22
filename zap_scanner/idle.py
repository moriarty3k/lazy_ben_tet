from __future__ import annotations

import shlex
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional

from .config import default_env_path, expand_path, load_env_file, optional_cfg, require_cfg
from .docker_up import ADDONS_DIR, export_addons, load_addons
from .export import export_scan_logs
from .helpers import die, validate_project_name
from .http_parser import PreparedRequest, RawHTTPRequest, prepare_request_file
from .orchestration import configure_scan_context_and_policy, start_active_scan, write_scan_metadata
from .policy import choose_scan_policy_interactive, import_policy_from_file
from .project import (
    create_project_dirs,
    default_host_session_path,
    default_zap_session_name,
    list_project_entries,
    print_project_list,
    project_work_dir,
    remove_project_files_and_session,
    zap_session_exists,
)
from .replay import replay_request_into_history
from .request_files import (
    is_managed_request_file,
    list_request_entries,
    read_multiline_request,
    remove_request_artifacts,
    request_artifact_paths,
    request_path_from_name,
    validate_request_name,
)
from .zap_client import ZapClient


@dataclass
class IdleState:
    """Mutable state for interactive idle mode."""
    zap_url: str
    api_key: str
    scheme: str = "https"
    replay: str = "api"
    no_context: bool = False
    zap_work_dir: str = "/zap/wrk"
    work_dir_raw: str = ""

    project: str = ""
    work_dir: Optional[Path] = None
    requests_dir: Optional[Path] = None
    exports_dir: Optional[Path] = None
    policies_dir: Optional[Path] = None
    request_path: Optional[Path] = None
    request_crlf_path: Optional[Path] = None
    body_path: Optional[Path] = None
    policy_name: str = ""
    session_name: str = ""
    context_id: Optional[str] = None
    fixed_raw: str = ""
    parsed: Optional[RawHTTPRequest] = None
    last_scan_id: Optional[str] = None
    zap: Optional[ZapClient] = None
    env_path: Optional[Path] = None


def set_project_state(
    state: IdleState,
    project: str,
    work_dir_raw: str,
    work_dir: Path,
    requests_dir: Path,
    exports_dir: Path,
    policies_dir: Path,
) -> None:
    """Commit a selected project to idle state and clear stale request/scan state."""
    state.project = project
    state.work_dir_raw = work_dir_raw
    state.work_dir = work_dir
    state.requests_dir = requests_dir
    state.exports_dir = exports_dir
    state.policies_dir = policies_dir
    state.session_name = default_zap_session_name(project, state.zap_work_dir)
    state.context_id = None
    state.request_path = None
    state.request_crlf_path = None
    state.body_path = None
    state.fixed_raw = ""
    state.parsed = None
    state.last_scan_id = None
    state.policy_name = ""


def idle_env_path(state: IdleState) -> Path:
    return state.env_path or default_env_path()


def print_project_state(state: IdleState) -> None:
    """Print the currently selected project paths."""
    print(f"[+] Project: {state.project}")
    print(f"[+] Work dir: {state.work_dir}")
    print(f"[+] Requests dir: {state.requests_dir}")
    print(f"[+] Exports dir: {state.exports_dir}")
    print(f"[+] Policies dir: {state.policies_dir}")
    print(f"[+] Config env: {idle_env_path(state)}")
    print(f"[+] ZAP session path: {state.session_name}")


def print_request_list(state: IdleState) -> None:
    """Print available raw request files for the selected project."""
    if not idle_project_ready(state):
        return
    assert state.requests_dir is not None
    print(f"[+] Requests dir: {state.requests_dir}")
    entries = list_request_entries(state.requests_dir)
    if not entries:
        print("[!] No requests found. Use: rn [name]")
        return

    print("[+] Available requests:")
    selected_path = state.request_path.resolve() if state.request_path else None
    for idx, path in enumerate(entries, start=1):
        marker = " *" if selected_path and path.resolve() == selected_path else ""
        crlf_state = "crlf: yes" if path.with_name(path.stem + "-crlf.txt").exists() else "crlf: no"
        body_state = "body: yes" if path.with_name(path.stem + "-body.txt").exists() else "body: no"
        print(f"    {idx}. {path.stem}{marker} ({crlf_state}, {body_state}) - {path.name}")


def idle_print_help() -> None:
    print(
        "\nCommands:\n"
        "  pl                  List projects under WORK_DIR\n"
        "  pn <name>           New project + new ZAP session\n"
        "  pc <name>           Choose project, load its ZAP session\n"
        "  po <name>           Overwrite project files + ZAP session\n"
        "  rl                  List requests in the selected project\n"
        "  rn [name]           New request; paste raw HTTP request now\n"
        "  rc <name>           Choose an existing request\n"
        "  ro <name>           Overwrite an existing request\n"
        "  pol [name]          Choose/select a scan policy\n"
        "  pol import <file>   Import a .policy file\n"
        "  pol clear           Clear policy (use ZAP default)\n"
        "  ao export [path]    Export installed add-ons to a portable archive\n"
        "  ao load <archive> [target_zap_home]\n"
        "                      Sideload add-ons into a ZAP home dir (no webswing/marketplace wait)\n"
        "  sc [-w]             Replay request + start active scan (-w: wait)\n"
        "  st [scan_id]        Show scan percentage\n"
        "  w [scan_id]         Wait until scan reaches 100%\n"
        "  lg [scan_id]        Export logs for scan_id or last scan\n"
        "  s                   Full state dump\n"
        "  z                   Test ZAP API connection\n"
        "  sv                  Show ZAP session persistence status\n"
        "  h / ?               Show this help\n"
        "  x / q               Quit\n"
    )


def idle_header(state: IdleState) -> None:
    """Compact one-line status bar, printed above every prompt."""
    scan = state.last_scan_id or "-"
    line = (
        f"[proj {state.project or '-'}] [req {state.request_path.stem if state.request_path else '-'}] "
        f"[policy {state.policy_name or 'default'}] [session {'ok' if state.session_name else '-'}] "
        f"[last-scan {scan}]"
    )
    print(line)
    print("-" * min(len(line), 100))


def idle_save_state_env(state: IdleState) -> None:
    """Runtime state stays in memory for idle mode."""
    return


def idle_project_ready(state: IdleState) -> bool:
    if (
        not state.project
        or state.work_dir is None
        or state.exports_dir is None
        or state.requests_dir is None
        or state.policies_dir is None
    ):
        print("[!] No project selected. Run: pn <name> or pc <name>")
        return False
    return True


def idle_zap(state: IdleState) -> ZapClient:
    if state.zap is None:
        state.zap = ZapClient(state.zap_url, state.api_key)
    return state.zap


def idle_prepare_project(state: IdleState, mode: str, project: str, work_dir_raw: str = "") -> None:
    project_name = validate_project_name(project)
    if not project_name:
        return
    project = project_name
    mode = mode.lower().strip()
    if mode not in {"new", "choose", "overwrite"}:
        print("[!] Usage: pn|pc|po <name>")
        return

    work_dir = project_work_dir(work_dir_raw, project)
    session_host_path = default_host_session_path(project, work_dir_raw)
    session_name = default_zap_session_name(project, state.zap_work_dir)

    if mode == "new":
        if work_dir.exists() or session_host_path.exists():
            print(f"[!] Project already exists: {project}")
            print("[!] Use: pc <name> or po <name>")
            return
        work_dir, requests_dir, exports_dir, policies_dir = create_project_dirs(work_dir_raw, project)
        action = "new"
    elif mode == "choose":
        if not work_dir.exists():
            print(f"[!] Project folder does not exist: {work_dir}")
            print("[!] Use: pn <name>")
            return
        if not session_host_path.exists():
            print(f"[!] ZAP session file does not exist: {session_host_path}")
            print("[!] Use: pn <name> to create it, or po <name> to reset it.")
            return
        work_dir, requests_dir, exports_dir, policies_dir = create_project_dirs(work_dir_raw, project)
        action = "load"
    else:
        print(f"[!] Overwriting project: {project}")
        remove_project_files_and_session(work_dir_raw, project)
        work_dir, requests_dir, exports_dir, policies_dir = create_project_dirs(work_dir_raw, project)
        action = "overwrite"

    try:
        zap = idle_zap(state)
        print(f"[+] ZAP version: {zap.version()}")
        if action == "load":
            data = zap.load_session(session_name)
            api_action = "loadSession"
        elif action == "new":
            data = zap.new_session(session_name, overwrite=False)
            api_action = "newSession"
        else:
            data = zap.new_session(session_name, overwrite=True)
            api_action = "newSession overwrite"

        if data.get("code"):
            print(f"[!] {api_action} failed: {data}")
            if action == "new":
                remove_project_files_and_session(work_dir_raw, project)
            return
    except Exception as exc:
        print(f"[!] ZAP project/session operation failed: {exc}")
        if action == "new":
            remove_project_files_and_session(work_dir_raw, project)
        return

    set_project_state(state, project, work_dir_raw, work_dir, requests_dir, exports_dir, policies_dir)
    idle_save_state_env(state)
    print_project_state(state)
    if action == "load":
        print(f"[+] Loaded existing ZAP session: {state.session_name}")
    elif action == "new":
        print(f"[+] Created new ZAP session without overwriting: {state.session_name}")
    else:
        print(f"[+] Overwrote ZAP session: {state.session_name}")


def idle_select_project(state: IdleState, project: str, work_dir_raw: str = "") -> None:
    """Backward-compatible wrapper: choose existing project instead of overwriting."""
    idle_prepare_project(state, "choose", project, work_dir_raw)


def idle_next_request_path(state: IdleState) -> Path:
    assert state.requests_dir is not None
    for i in range(1, 1000):
        candidate = state.requests_dir / f"{state.project}-{i:02d}.txt"
        if not candidate.exists():
            return candidate
    return state.requests_dir / f"{state.project}-{int(time.time())}.txt"


def load_request_from_path(state: IdleState, request_path: Path) -> None:
    """Normalize, parse, and select an existing raw request path."""
    if not request_path.exists():
        print(f"[!] Request file does not exist: {request_path}")
        return
    if not request_path.is_file():
        print(f"[!] Request path is not a file: {request_path}")
        return

    prepared = prepare_request_file(request_path, default_scheme=state.scheme)

    state.request_path = prepared.request_path
    state.request_crlf_path = prepared.request_crlf_path
    state.body_path = prepared.body_path
    state.fixed_raw = prepared.fixed_raw
    state.parsed = prepared.parsed
    state.context_id = None
    state.last_scan_id = None
    idle_save_state_env(state)

    print(f"[+] Request: {prepared.request_path}")
    print(f"[+] CRLF: {prepared.request_crlf_path}")
    print(f"[+] Body: {prepared.body_path}")
    print(f"[+] Parsed: {prepared.parsed.method} {prepared.parsed.full_url}")


def idle_prepare_request(state: IdleState, mode: str, request_name: str = "") -> None:
    """Create, choose, or overwrite a project-local request file."""
    if not idle_project_ready(state):
        return
    assert state.requests_dir is not None

    mode = mode.lower().strip()
    if mode not in {"new", "choose", "overwrite"}:
        print("[!] Usage: rn [name] | rc <name> | ro <name>")
        return
    short_cmd = {"new": "rn", "choose": "rc", "overwrite": "ro"}[mode]

    if mode == "new" and not request_name:
        request_path = idle_next_request_path(state)
    else:
        if not request_name:
            print(f"[!] Usage: {short_cmd} <name>")
            return
        try:
            request_path = request_path_from_name(state.requests_dir, request_name)
        except ValueError:
            return

    if mode == "new":
        existing = [p for p in request_artifact_paths(request_path) if p.exists()]
        if existing:
            print(f"[!] Request already exists: {request_path.name}")
            print("[!] Use: rc <name> or ro <name>")
            return
        print(f"[+] Creating request: {request_path}")
        read_multiline_request(request_path)
        load_request_from_path(state, request_path)
        return

    if mode == "choose":
        if not request_path.exists():
            print(f"[!] Request does not exist: {request_path}")
            print("[!] Use: rn <name>")
            return
        load_request_from_path(state, request_path)
        return

    print(f"[!] Overwriting request: {request_path}")
    remove_request_artifacts(request_path)
    read_multiline_request(request_path)
    load_request_from_path(state, request_path)


def idle_load_request(state: IdleState, input_value: str = "") -> None:
    """Backward-compatible wrapper: choose existing request if given, otherwise create next request."""
    if input_value:
        idle_prepare_request(state, "choose", input_value)
    else:
        idle_prepare_request(state, "new", "")


def idle_ensure_context_and_policy(state: IdleState) -> None:
    if state.parsed is None:
        print("[!] No request loaded. Run: rn [name]")
        return
    state.context_id = configure_scan_context_and_policy(
        zap=idle_zap(state),
        parsed=state.parsed,
        project=state.project,
        no_context=state.no_context,
        context_id=state.context_id,
        policy_name=state.policy_name,
    )


def idle_replay_current_request(state: IdleState) -> bool:
    if state.parsed is None or not state.fixed_raw:
        print("[!] No request loaded. Run: rn [name]")
        return False
    if state.exports_dir is None:
        print("[!] No export directory. Run: pn <name>")
        return False

    return replay_request_into_history(
        zap=idle_zap(state),
        replay_mode=state.replay,
        fixed_raw=state.fixed_raw,
        parsed=state.parsed,
        exports_dir=state.exports_dir,
        zap_proxy_url=state.zap_url,
    )


def idle_start_scan(state: IdleState, parts: List[str]) -> None:
    if not idle_project_ready(state):
        return
    if state.parsed is None:
        print("[!] No request loaded. Run: rn [name]")
        return
    if state.exports_dir is None:
        print("[!] No export dir. Run: pn <name>")
        return
    if state.request_path is None or state.request_crlf_path is None or state.body_path is None:
        print("[!] Request artifacts are missing. Run: rc <name>")
        return

    wait_after_start = False
    cleaned: List[str] = []
    for part in parts:
        if part == "--wait":
            wait_after_start = True
        else:
            cleaned.append(part)
    if cleaned:
        print(f"[!] Ignoring unexpected scan argument(s): {' '.join(cleaned)}")
        print("[!] Use the policy command first if you want a non-default scan policy.")

    try:
        print(f"[+] ZAP version: {idle_zap(state).version()}")
        idle_ensure_context_and_policy(state)
        if state.parsed is None:
            return
        if not idle_replay_current_request(state):
            return

        scan_id = start_active_scan(idle_zap(state), state.parsed, state.policy_name, state.context_id)
        state.last_scan_id = scan_id
        idle_save_state_env(state)
        write_scan_metadata(
            export_dir=state.exports_dir,
            scan_id=scan_id,
            project=state.project,
            prepared=PreparedRequest(
                request_path=state.request_path,
                request_crlf_path=state.request_crlf_path,
                body_path=state.body_path,
                fixed_raw=state.fixed_raw,
                parsed=state.parsed,
            ),
            policy_name=state.policy_name,
            session_name=state.session_name,
        )

        if wait_after_start:
            idle_zap(state).wait_for_scan(scan_id)
        if state.session_name:
            print(f"[+] ZAP session is already persistent and auto-updated: {state.session_name}")
    except Exception as exc:
        print(f"[!] Scan failed: {exc}")


def idle_scan_id_from_args(state: IdleState, parts: List[str]) -> Optional[str]:
    if parts:
        return parts[0]
    if state.last_scan_id:
        return state.last_scan_id
    print("[!] No scan ID supplied and no previous scan exists")
    return None


def idle_status(state: IdleState, parts: List[str]) -> None:
    scan_id = idle_scan_id_from_args(state, parts)
    if not scan_id:
        return
    try:
        print(f"[+] Scan {scan_id}: {idle_zap(state).scan_status(scan_id)}%")
    except Exception as exc:
        print(f"[!] Status failed: {exc}")


def idle_wait(state: IdleState, parts: List[str]) -> None:
    scan_id = idle_scan_id_from_args(state, parts)
    if not scan_id:
        return
    try:
        idle_zap(state).wait_for_scan(scan_id)
        if state.session_name:
            print(f"[+] ZAP session is already persistent and auto-updated: {state.session_name}")
    except Exception as exc:
        print(f"[!] Wait failed: {exc}")


def idle_export_logs(state: IdleState, parts: List[str]) -> None:
    if state.parsed is None:
        print("[!] No request loaded, so base URL is unknown. Run rn/rc first, or load the matching project env.")
        return
    if state.exports_dir is None:
        print("[!] No export dir. Run: pn <name>")
        return
    scan_id = idle_scan_id_from_args(state, parts)
    if not scan_id:
        return

    try:
        status = idle_zap(state).scan_status(scan_id)
        if status != "100":
            print(f"[!] Scan {scan_id} is {status}%; exported logs may be partial. Use wait {scan_id} for full results.")
        export_scan_logs(idle_zap(state), scan_id, state.exports_dir, state.parsed.full_url)
    except Exception as exc:
        print(f"[!] Log export failed: {exc}")


def idle_show(state: IdleState) -> None:
    print(f"Project     : {state.project or '-'}")
    print(f"Work dir    : {state.work_dir or '-'}")
    print(f"Policies dir: {state.policies_dir or '-'}")
    print(f"Request     : {state.request_path or '-'}")
    print(f"Parsed URL  : {state.parsed.full_url if state.parsed else '-'}")
    print(f"Policy      : {state.policy_name or 'ZAP default'}")
    print(f"ZAP session : {state.session_name or '-'}")
    print(f"Context ID  : {state.context_id or '-'}")
    print(f"Last scan ID: {state.last_scan_id or '-'}")
    print(f"ZAP URL     : {state.zap_url}")
    print(f"Replay      : {state.replay}")


def idle_policy(state: IdleState, parts: List[str]) -> None:
    """Handle idle-mode policy selection/import without creating or deleting policies."""
    try:
        zap = idle_zap(state)
        if not parts:
            if not idle_project_ready(state):
                return
            assert state.policies_dir is not None
            state.policy_name = choose_scan_policy_interactive(
                zap,
                current_policy=state.policy_name,
                policies_dir=state.policies_dir,
                work_dir_raw=state.work_dir_raw,
                zap_work_dir=state.zap_work_dir,
            )
            print(f"[+] Active policy: {state.policy_name or 'ZAP default'}")
            return

        action = parts[0].lower()
        if action in {"0", "default", "none", "clear"}:
            state.policy_name = ""
            print("[+] Policy cleared; scans will use ZAP's default policy.")
            return

        if action == "import":
            if len(parts) < 2:
                print("[!] Usage: policy import <file.policy>")
                return
            if not idle_project_ready(state):
                return
            assert state.policies_dir is not None
            imported = import_policy_from_file(zap, parts[1], state.policies_dir, state.work_dir_raw, state.zap_work_dir)
            if len(imported) == 1:
                state.policy_name = imported[0]
            else:
                state.policy_name = choose_scan_policy_interactive(
                    zap,
                    current_policy=state.policy_name,
                    policies_dir=state.policies_dir,
                    work_dir_raw=state.work_dir_raw,
                    zap_work_dir=state.zap_work_dir,
                )
            print(f"[+] Active policy: {state.policy_name or 'ZAP default'}")
            return

        requested = " ".join(parts)
        names = zap.scan_policy_names()
        if requested in names:
            state.policy_name = requested
            print(f"[+] Active policy: {state.policy_name}")
            return

        print(f"[!] Policy does not exist: {requested!r}")
        from .policy import print_scan_policies
        print_scan_policies(names)
        if idle_project_ready(state):
            assert state.policies_dir is not None
            state.policy_name = choose_scan_policy_interactive(
                zap,
                current_policy=state.policy_name,
                policies_dir=state.policies_dir,
                work_dir_raw=state.work_dir_raw,
                zap_work_dir=state.zap_work_dir,
            )
            print(f"[+] Active policy: {state.policy_name or 'ZAP default'}")
    except Exception as exc:
        print(f"[!] Policy command failed: {exc}")


def idle_addons(state: IdleState, parts: List[str]) -> None:
    """Export installed ZAP add-ons to a portable archive, or sideload one into a ZAP home dir."""
    usage = "[!] Usage: ao export [path] | ao load <archive> [target_zap_home]"
    if not parts:
        print(usage)
        return

    action = parts[0].lower()
    try:
        if action == "export":
            dest = Path(parts[1]) if len(parts) > 1 else None
            path = export_addons(dest)
            print(f"[+] Exported add-ons: {path}")
        elif action == "load":
            if len(parts) < 2:
                print(usage)
                return
            target = Path(parts[2]) if len(parts) > 2 else None
            loaded = load_addons(Path(parts[1]), target)
            print(f"[+] Sideloaded {len(loaded)} add-on(s) into {(target or ADDONS_DIR)}/plugin")
            print("[+] Restart the target ZAP instance to pick them up (no marketplace/webswing install needed).")
        else:
            print(usage)
    except Exception as exc:
        print(f"[!] Add-on command failed: {exc}")


def run_idle_mode(args: "argparse.Namespace") -> None:  # type: ignore[name-defined]
    env_path = expand_path(args.env).resolve() if args.env else default_env_path()
    file_env = load_env_file(env_path)

    zap_work_dir = optional_cfg("ZAP_WORK_DIR", file_env, args.zap_work_dir, "/zap/wrk")
    state = IdleState(
        zap_url=require_cfg("ZAP_URL", file_env, env_path, args.zap_url),
        api_key=require_cfg("ZAP_API_KEY", file_env, env_path, args.api_key),
        scheme=args.scheme,
        replay=args.replay,
        no_context=args.no_context,
        zap_work_dir=zap_work_dir,
        env_path=env_path,
    )

    project = ""
    if args.project:
        project = validate_project_name(args.project) or ""
    work_dir_raw = require_cfg("WORK_DIR", file_env, env_path, args.work_dir)
    state.work_dir_raw = work_dir_raw
    state.policy_name = ""

    if project:
        idle_prepare_project(state, "choose" if zap_session_exists(project, work_dir_raw) else "new", project, work_dir_raw)
        if args.import_policy:
            idle_policy(state, ["import", args.import_policy])
        elif args.policy:
            idle_policy(state, [args.policy])
        if args.request:
            idle_load_request(state, args.request)
    else:
        print("[+] Idle mode started. No project selected yet.")
        print(f"[+] Config env: {env_path}")

    idle_print_help()

    while True:
        idle_header(state)
        try:
            line = input("zap-idle> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\n[+] Exiting idle mode")
            return

        if not line:
            continue

        try:
            parts = shlex.split(line)
        except ValueError as exc:
            print(f"[!] Bad command quoting: {exc}")
            continue

        cmd = parts[0].lower()
        rest = parts[1:]

        if cmd in {"x", "q"}:
            print("[+] Bye")
            return
        if cmd in {"h", "?"}:
            idle_print_help()
        elif cmd == "pl":
            print_project_list(work_dir_raw, state.project)
        elif cmd in {"pn", "pc", "po"}:
            mode = {"pn": "new", "pc": "choose", "po": "overwrite"}[cmd]
            if len(rest) != 1:
                print(f"[!] Usage: {cmd} <name>")
                print("[!] Project names must not contain spaces or blank characters. Use '-' or '_' instead.")
                print("[!] WORK_DIR comes from the shared .env file or the --work-dir option used when starting the script.")
                continue
            idle_prepare_project(state, mode, rest[0], work_dir_raw)
        elif cmd == "rl":
            print_request_list(state)
        elif cmd in {"rn", "rc", "ro"}:
            mode = {"rn": "new", "rc": "choose", "ro": "overwrite"}[cmd]
            if mode == "new":
                if len(rest) > 1:
                    print("[!] Usage: rn [name]")
                    continue
                idle_prepare_request(state, "new", rest[0] if rest else "")
            else:
                if len(rest) != 1:
                    print(f"[!] Usage: {cmd} <name>")
                    continue
                idle_prepare_request(state, mode, rest[0])
        elif cmd == "pol":
            idle_policy(state, rest)
        elif cmd == "ao":
            idle_addons(state, rest)
        elif cmd == "sc":
            idle_start_scan(state, ["--wait" if part == "-w" else part for part in rest])
        elif cmd == "st":
            idle_status(state, rest)
        elif cmd == "w":
            idle_wait(state, rest)
        elif cmd == "lg":
            idle_export_logs(state, rest)
        elif cmd == "s":
            idle_show(state)
        elif cmd == "z":
            try:
                print(f"[+] ZAP version: {idle_zap(state).version()}")
            except Exception as exc:
                print(f"[!] ZAP check failed: {exc}")
        elif cmd == "sv":
            if not state.session_name:
                print("[!] No session selected. Run pn/pc first.")
                continue
            try:
                print(f"[+] ZAP session is already persistent and auto-updated: {state.session_name}")
                print(f"[+] Session location: {idle_zap(state).session_location()}")
            except Exception as exc:
                print(f"[!] Session status check failed: {exc}")
        else:
            print(f"[!] Unknown command: {cmd}. Try h")
