from __future__ import annotations

import argparse
from pathlib import Path

from .banner import print_startup_banner
from .config import default_env_path, expand_path, load_env_file, optional_cfg, require_cfg
from .docker_up import check_addon_updates
from .export import export_scan_logs
from .helpers import die, prompt, validate_project_name
from .http_parser import prepare_request_file
from .idle import IdleState, run_idle_mode
from .orchestration import configure_scan_context_and_policy, start_active_scan, write_scan_metadata
from .policy import resolve_cli_policy
from .project import (
    default_host_session_path,
    default_zap_session_name,
    project_work_dir,
    remove_project_files_and_session,
    zap_session_exists,
)
from .replay import replay_request_into_history
from .request_files import (
    read_multiline_request,
    remove_request_artifacts,
    request_artifact_paths,
    request_path_from_name,
    resolve_request_path,
    validate_request_name,
)
from .zap_client import ZapClient


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create a ZAP session, keep project files under a project folder, scan one raw HTTP request, and export scan traffic."
    )
    parser.add_argument("--env", default="", help="Optional env file to load first")
    parser.add_argument("--zap-url", default="", help="ZAP API base URL, e.g. http://127.0.0.1:4444")
    parser.add_argument("--api-key", default="", help="ZAP API key")
    parser.add_argument("--project", default="", help="Project code/name, e.g. VPMS-69420")
    parser.add_argument("--project-mode", default="auto", choices=["auto", "new", "choose", "overwrite"], help="Session/project handling for non-idle mode")
    parser.add_argument("--work-dir", default="", help="Project work directory")
    parser.add_argument("--request", default="", help="Request name under project/requests, or raw request file path")
    parser.add_argument("--request-mode", default="auto", choices=["auto", "new", "choose", "overwrite"], help="Request handling for non-idle mode")
    parser.add_argument("--policy", default="", help="Existing ZAP Active Scan policy name; omit to use ZAP's default policy")
    parser.add_argument("--import-policy", default="", help="Copy a .policy file into project/policies, import it into ZAP, then use it")
    parser.add_argument("--zap-work-dir", default="", help="Path where ZAP sees WORK_DIR, e.g. /zap/wrk for the Docker mount")
    parser.add_argument("--strength", default="", help=argparse.SUPPRESS)
    parser.add_argument("--threshold", default="", help=argparse.SUPPRESS)
    parser.add_argument("--session", default="", help="ZAP session path/name as seen by ZAP; default is <ZAP_WORK_DIR>/<project>.session")
    parser.add_argument("--scheme", default="https", choices=["http", "https"], help="Default scheme for relative raw requests")
    parser.add_argument("--replay", default="api", choices=["api", "proxy", "none"], help="How to populate ZAP history")
    parser.add_argument("--recreate-policy", action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--no-new-session", action="store_true", help="Do not create a fresh ZAP session")
    parser.add_argument("--no-context", action="store_true", help="Do not create/scope a ZAP context")
    parser.add_argument("--no-scan", action="store_true", help="Stop after populating request/history")
    parser.add_argument("--no-poll", action="store_true", help="Do not poll scan to completion")
    parser.add_argument("--export-only", default="", help="Only export logs for an existing scan ID")
    parser.add_argument("--idle", action="store_true", help="Start interactive idle command mode")
    parser.add_argument("--no-banner", action="store_true", help="Skip startup ASCII banner")
    parser.add_argument("--no-update-check", action="store_true", help="Skip the ZAP add-on update check on startup")
    args = parser.parse_args()

    print_startup_banner(args.no_banner)

    env_path = expand_path(args.env).resolve() if args.env else default_env_path()
    file_env = load_env_file(env_path)

    if not args.no_update_check:
        check_addon_updates()

    if args.idle:
        run_idle_mode(args)
        return

    zap_url = require_cfg("ZAP_URL", file_env, env_path, args.zap_url)
    api_key = require_cfg("ZAP_API_KEY", file_env, env_path, args.api_key)

    if args.project:
        project = validate_project_name(args.project)
        if not project:
            die("Invalid project name")
    else:
        while True:
            project = validate_project_name(prompt("Project code/name", "VPMS-69420", required=True))
            if project:
                break

    work_dir_raw = require_cfg("WORK_DIR", file_env, env_path, args.work_dir)
    zap_work_dir = optional_cfg("ZAP_WORK_DIR", file_env, args.zap_work_dir, "/zap/wrk")
    work_dir = project_work_dir(work_dir_raw, project)
    request_input = args.request

    project_mode = args.project_mode
    if project_mode == "auto":
        project_mode = "choose" if zap_session_exists(project, work_dir_raw) else "new"

    if not args.no_new_session and not args.export_only:
        session_host_path = default_host_session_path(project, work_dir_raw)
        if project_mode == "new" and (work_dir.exists() or session_host_path.exists()):
            die(f"Project already exists: {project}. Use --project-mode choose or --project-mode overwrite.")
        if project_mode == "choose" and (not work_dir.exists() or not session_host_path.exists()):
            die(f"Project/session does not exist for {project}. Use --project-mode new or --project-mode overwrite.")
        if project_mode == "overwrite":
            remove_project_files_and_session(work_dir_raw, project)

    session_name = args.session or default_zap_session_name(project, zap_work_dir)
    exports_dir = work_dir / "exports"
    requests_dir = work_dir / "requests"
    policies_dir = work_dir / "policies"
    for directory in [requests_dir, exports_dir, policies_dir]:
        directory.mkdir(parents=True, exist_ok=True)

    policy_name = ""

    if request_input:
        request_input_is_path = Path(request_input).is_absolute() or "/" in request_input or "\\" in request_input
        if request_input_is_path:
            request_path = resolve_request_path(request_input, work_dir, project)
        else:
            clean_request = validate_request_name(request_input)
            if not clean_request:
                die("Invalid request name")
            request_path = request_path_from_name(requests_dir, clean_request)
    else:
        request_path = resolve_request_path("", work_dir, project)

    request_mode = args.request_mode
    if request_mode == "auto":
        request_mode = "choose" if request_path.exists() else "new"

    if request_mode == "new":
        existing = [p for p in request_artifact_paths(request_path) if p.exists()]
        if existing:
            die(f"Request already exists: {request_path}. Use --request-mode choose or --request-mode overwrite.")
        print(f"[+] Creating request: {request_path}")
        read_multiline_request(request_path)
    elif request_mode == "choose":
        if not request_path.exists():
            die(f"Request does not exist: {request_path}. Use --request-mode new or --request-mode overwrite.")
    elif request_mode == "overwrite":
        print(f"[!] Overwriting request: {request_path}")
        remove_request_artifacts(request_path)
        read_multiline_request(request_path)
    else:
        die(f"Unsupported request mode: {request_mode}")

    print(f"[+] Work dir: {work_dir}")
    print(f"[+] Requests dir: {requests_dir}")
    print(f"[+] Exports dir: {exports_dir}")
    print(f"[+] Policies dir: {policies_dir}")
    print(f"[+] Config env: {env_path}")
    print(f"[+] ZAP session path: {session_name}")
    print(f"[+] Raw request: {request_path}")

    prepared = prepare_request_file(request_path, default_scheme=args.scheme)
    parsed = prepared.parsed

    print(f"[+] Wrote CRLF request: {prepared.request_crlf_path}")
    print(f"[+] Wrote body file: {prepared.body_path}")
    print(f"[+] Parsed method: {parsed.method}")
    print(f"[+] Parsed URL: {parsed.full_url}")

    zap = ZapClient(zap_url, api_key)

    print("[+] Testing ZAP connection")
    print(f"[+] ZAP version: {zap.version()}")

    if args.export_only:
        export_scan_logs(zap, args.export_only, exports_dir, parsed.full_url)
        return

    if not args.no_new_session:
        if project_mode == "choose":
            print(f"[+] Loading existing ZAP session: {session_name}")
            data = zap.load_session(session_name)
            if data.get("code"):
                die(f"loadSession failed: {data}")
        elif project_mode == "new":
            print(f"[+] Creating new ZAP session without overwrite: {session_name}")
            data = zap.new_session(session_name, overwrite=False)
            if data.get("code"):
                die(f"newSession failed: {data}")
        else:
            print(f"[+] Overwriting ZAP session: {session_name}")
            data = zap.new_session(session_name, overwrite=True)
            if data.get("code"):
                die(f"newSession overwrite failed: {data}")
        print(f"[+] Session location: {zap.session_location()}")

    policy_name = resolve_cli_policy(
        zap,
        policy_name=args.policy,
        import_policy_path=args.import_policy,
        policies_dir=policies_dir,
        work_dir_raw=work_dir_raw,
        zap_work_dir=zap_work_dir,
    )

    context_id = configure_scan_context_and_policy(
        zap=zap,
        parsed=parsed,
        project=project,
        no_context=args.no_context,
        context_id=None,
        policy_name=policy_name,
    )

    replay_request_into_history(
        zap=zap,
        replay_mode=args.replay,
        fixed_raw=prepared.fixed_raw,
        parsed=parsed,
        exports_dir=exports_dir,
        zap_proxy_url=zap_url,
        fatal_on_error=True,
        skip_warning="[!] Replay skipped. The request must already exist in ZAP Sites Tree/history or scan may fail.",
    )

    if args.no_scan:
        print("[+] --no-scan used; stopping before Active Scan")
        return

    scan_id = start_active_scan(zap, parsed, policy_name, context_id)
    write_scan_metadata(exports_dir, scan_id, project, prepared, policy_name, session_name)

    if not args.no_poll:
        zap.wait_for_scan(scan_id)

    print(f"[+] ZAP session is already persistent and auto-updated: {session_name}")

    print("[+] Exporting scan logs")
    export_scan_logs(zap, scan_id, exports_dir, parsed.full_url)

    print("[+] Done")
