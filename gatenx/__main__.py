#!/usr/bin/env python3
"""Unified single-process CLI & server entrypoint for GateNx.

Starts Gateway (:9099) + HTTPS Content Scanner (:8888) + Threat Intel (:9097) +
Dashboard (:9098) inside ONE Python process so all layers share a single neural
classifier in RAM.

Usage:
    gatenx                                    # start all 4 layers (strict mode)
    gatenx --setup                            # interactive onboarding wizard
    gatenx run --claude [args...]             # launch Claude Code protected
    gatenx run --codex [args...]              # launch Codex CLI protected
    gatenx run --opencode [args...]           # launch OpenCode protected
    gatenx run --<cmd> [args...]              # launch ANY CLI tool protected
    gatenx trust-ca                           # install RFC 5280 HTTPS CA trust
    gatenx untrust-ca                         # remove GateNx CA from OS trust store
    gatenx --status                           # terminal operator monitor
    gatenx --help                             # full CLI reference
"""
from __future__ import annotations

import argparse
import os
import signal
import sys
import threading

from gatenx import __version__
from gatenx.config import (
    DASHBOARD_PORT,
    GATEWAY_PORT,
    INTEL_PORT,
    SCANNER_PORT,
    SCANNER_REVERSE_PORT,
)
from gatenx.policy import load_policy
from gatenx.settings import apply_settings_to_runtime, load_saved_settings, SETTINGS_PATH


def start_stack(
    *,
    host: str | None = None,
    dashboard_host: str | None = None,
    mode: str | None = None,
    policy_path: str | None = None,
    profile: str | None = None,
    with_gateway: bool = True,
    with_intel: bool = True,
    with_dashboard: bool = True,
    with_scanner: bool = False,
    gateway_port: int | None = None,
    intel_port: int | None = None,
    dashboard_port: int | None = None,
    scanner_port: int | None = None,
    reverse_upstream: str | None = None,
    reverse_host: str | None = None,
    reverse_port: int | None = None,
    lock_settings: bool = False,
) -> tuple[dict, list[tuple[str, object, threading.Thread]]]:
    """Apply policy (plus persisted settings.json when present) and start GateNx servers.

    Security invariant: `--host 0.0.0.0` exposes only the proxy data plane (Gateway & Scanner).
    The Dashboard (:9098) and internal Threat Intel API (:9097) stay bound to localhost
    (`127.0.0.1`) unless explicitly overridden via `dashboard_host` / `DASHBOARD_HOST`.
    """
    eff_policy_path = policy_path or os.environ.get("GATENX_POLICY", "").strip() or None
    if eff_policy_path is not None:
        if SETTINGS_PATH.exists():
            # Preserve saved non-policy runtime config (d3_model, ollama_url, routes, allow_private)
            saved = load_saved_settings()
            apply_settings_to_runtime(saved, honor_env=True)
        policy = load_policy(mode=mode, policy_path=eff_policy_path)
        if profile:
            policy["profile"] = profile
    elif SETTINGS_PATH.exists():
        saved = load_saved_settings()
        if mode is not None:
            from gatenx.settings import validate_and_merge_settings

            saved, _ = validate_and_merge_settings(saved, {"mode": mode})
        if profile:
            saved["profile"] = profile
        policy = apply_settings_to_runtime(saved, honor_env=True)
    else:
        policy = load_policy(mode=mode, policy_path=policy_path)
        if profile:
            policy["profile"] = profile

    running: list[tuple[str, object, threading.Thread]] = []

    if with_intel:
        from gatenx import intel

        intel.set_policy(policy)
        intel.auto_resolve_d3_model()
        srv = intel.create_server(host="127.0.0.1", port=intel_port if intel_port is not None else INTEL_PORT)
        t = threading.Thread(target=srv.serve_forever, name="nb-intel", daemon=True)
        t.start()
        running.append(("Threat Intel", srv, t))

    if with_gateway:
        from gatenx import gateway

        gateway.set_policy(policy)
        srv = gateway.create_server(host=host, port=gateway_port if gateway_port is not None else GATEWAY_PORT)
        t = threading.Thread(target=srv.serve_forever, name="nb-gateway", daemon=True)
        t.start()
        running.append(("LLM Gateway", srv, t))

    if with_scanner:
        from gatenx import scanner

        scanner.set_policy(policy)
        srv = scanner.create_server(
            host=host,
            port=scanner_port if scanner_port is not None else SCANNER_PORT,
            reverse_upstream=None,
        )
        t = threading.Thread(target=srv.serve_forever, name="nb-scanner", daemon=True)
        t.start()
        running.append(("Content Scanner", srv, t))

    if reverse_upstream:
        from gatenx import scanner

        scanner.set_policy(policy)
        # Default Reverse Shield to loopback unless --reverse-host is explicitly specified
        # (never silently inherit --host 0.0.0.0).
        srv = scanner.create_server(
            host=reverse_host or "127.0.0.1",
            port=reverse_port if reverse_port is not None else SCANNER_REVERSE_PORT,
            reverse_upstream=reverse_upstream,
            reverse_only=True,
        )
        t = threading.Thread(target=srv.serve_forever, name="nb-reverse-shield", daemon=True)
        t.start()
        running.append(("Reverse Shield", srv, t))

    if with_dashboard:
        from gatenx import dashboard

        if lock_settings:
            dashboard.READ_ONLY = True
        srv = dashboard.create_server(
            host=dashboard_host,
            port=dashboard_port if dashboard_port is not None else DASHBOARD_PORT,
        )
        t = threading.Thread(target=srv.serve_forever, name="nb-dashboard", daemon=True)
        t.start()
        running.append(("Dashboard", srv, t))

    return policy, running


def stop_stack(running: list[tuple[str, object, threading.Thread]]) -> None:
    for _, srv, _ in running:
        try:
            srv.shutdown()
            srv.server_close()
        except Exception:
            pass


CLI_EPILOG = """
COMMANDS:
  gatenx                                Start GateNx (Gateway :9099 + HTTPS Scanner :8888 + Intel :9097 + Dashboard :9098)
  gatenx --setup                        Interactive setup wizard (env, auto-d3, CA install, google.com HTTPS test & Dashboard)
  gatenx run --claude [args...]         Launch Claude Code wrapped in GateNx protection
  gatenx run --codex [args...]          Launch Codex CLI wrapped in GateNx protection
  gatenx run --opencode [args...]       Launch OpenCode wrapped in GateNx protection
  gatenx run --<cmd> [args...]          Launch ANY agent/CLI tool (e.g. --kimi, --python3, --curl, --zsh)
  gatenx run --print-env                Print ready-to-paste shell export vars
  gatenx trust-ca [--renew]             Generate/trust RFC 5280 HTTPS CA + combined ca-bundle.pem
  gatenx untrust-ca [--delete-files]    Revoke GateNx HTTPS CA from OS trust store (optionally delete local CA files)
  gatenx measure [logs...] [--json]     Replay JSONL logs offline to calibrate strict vs balanced noise
  gatenx --status                       Open live terminal status monitor

EXAMPLES:
  gatenx --setup                        First-time guided setup & live HTTPS verification
  gatenx                                Start all GateNx protection layers (strict mode)
  gatenx --mode balanced                Start in balanced mode (async audit + sanitize)
  gatenx run --claude                   Open Claude Code protected on both Scanner & Gateway
  gatenx run --scanner-only --opencode  Open OpenCode with HTTP/HTTPS Artifact Shield only
  gatenx run --help                     Show all options for `gatenx run`
""".strip()


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="gatenx",
        description="GateNx — zero-trust prompt-injection, MCP & HTTPS artifact security gateway for AI agents.",
        epilog=CLI_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("--version", action="version", version=f"gatenx {__version__}")
    p.add_argument("--setup", action="store_true", help="Run the interactive setup & live HTTPS verification wizard")
    p.add_argument("--non-interactive", action="store_true", help="Use recommended defaults without prompting (for --setup)")
    p.add_argument("--no-browser", action="store_true", help="Do not auto-open the Dashboard browser window during --setup")
    p.add_argument("--mode", choices=["monitor", "balanced", "strict"], help="Policy preset (default: strict)")
    p.add_argument("--policy", help="Path to a YAML or JSON policy file")
    p.add_argument("--profile", choices=["generic", "pentest"], help="Directive persona profile")
    p.add_argument("--host", help="Bind host for Gateway & Scanner (default: 127.0.0.1; Dashboard stays localhost-only)")
    p.add_argument("--dashboard-host", help="Explicit bind host for Dashboard (default: 127.0.0.1)")
    p.add_argument("--with-scanner", action="store_true", help="Start the MITM HTTPS Content Scanner (:8888) [enabled by default]")
    p.add_argument("--no-scanner", action="store_true", help="Disable the MITM HTTPS Content Scanner (:8888)")
    p.add_argument("--scanner-port", type=int, help="Bind port for forward Content Scanner proxy (default: 8888)")
    p.add_argument("--reverse-upstream", help="Start an inline Reverse Shield proxy forwarding to this http(s):// upstream URL")
    p.add_argument("--reverse-port", type=int, help="Bind port for the inline Reverse Shield proxy (default: 8090)")
    p.add_argument("--reverse-host", help="Bind host for the inline Reverse Shield proxy (default: 127.0.0.1)")
    p.add_argument("--no-intel", action="store_true", help="Do not expose the standalone Threat Intel API (:9097)")
    p.add_argument("--no-dashboard", action="store_true", help="Do not start the Web Dashboard (:9098)")
    p.add_argument("--lock-settings", action="store_true", help="Lock Dashboard POST /api/settings (read-only UI)")
    p.add_argument("--status", action="store_true", help="Run the terminal status monitor instead of servers")
    p.add_argument("--once", action="store_true", help="Print a single snapshot and exit (used with --status)")
    return p


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    # Dispatch CLI subcommands before argparse so `gatenx run --claude ...` forwards flags untouched
    if raw_argv:
        head = raw_argv[0]
        if head == "run":
            from gatenx.wizard import run_wrapped_command

            return run_wrapped_command(raw_argv[1:])
        if head in ("trust-ca", "trust_ca"):
            from gatenx.wizard import cli_trust_ca

            return cli_trust_ca(raw_argv[1:])
        if head in ("untrust-ca", "untrust_ca"):
            from gatenx.wizard import cli_untrust_ca

            return cli_untrust_ca(raw_argv[1:])
        if head == "measure":
            from gatenx.measure import cli_measure

            return cli_measure(raw_argv[1:])
        if head == "setup":
            from gatenx.wizard import run_setup_wizard

            rest = raw_argv[1:]
            if any(a in ("-h", "--help") for a in rest):
                print("Usage: gatenx --setup [--non-interactive] [--no-browser]")
                return 0
            return run_setup_wizard(
                non_interactive="--non-interactive" in rest,
                open_browser="--no-browser" not in rest,
            )
        if head == "help":
            build_parser().print_help()
            return 0

    args = build_parser().parse_args(raw_argv)

    if args.setup:
        from gatenx.wizard import run_setup_wizard

        return run_setup_wizard(
            non_interactive=args.non_interactive,
            open_browser=not args.no_browser,
        )

    if args.status:
        from gatenx import status

        if args.once:
            print(status.render())
        else:
            status.main()
        return 0

    policy, running = start_stack(
        host=args.host,
        dashboard_host=args.dashboard_host,
        mode=args.mode,
        policy_path=args.policy,
        profile=args.profile,
        with_gateway=True,
        with_intel=not args.no_intel,
        with_dashboard=not args.no_dashboard,
        with_scanner=not args.no_scanner,
        scanner_port=args.scanner_port,
        reverse_upstream=args.reverse_upstream,
        reverse_host=args.reverse_host,
        reverse_port=args.reverse_port,
        lock_settings=args.lock_settings,
    )

    print(
        f"GateNx v{__version__} running "
        f"(mode={policy['mode']}, profile={policy.get('profile', 'generic')}, "
        f"gateway_assess={policy['gateway']['assessment_mode']})"
    )
    for name, srv, _ in running:
        bind_host, bind_port = srv.server_address[:2]
        upstream_note = f" -> {srv.reverse_upstream}" if getattr(srv, "reverse_upstream", None) else ""
        print(f"  {name:<18} http://{bind_host}:{bind_port}{upstream_note}")
        if name == "Dashboard":
            from gatenx import dashboard as _dash

            if _dash.READ_ONLY:
                print(f"  {'Dashboard Auth':<18} LOCKED (read-only settings)")
            elif sys.stdout.isatty() and os.environ.get("GATENX_SUPPRESS_TOKEN_STDOUT", "").strip() != "1":
                print(f"  {'Dashboard Token':<18} {_dash.ADMIN_TOKEN}")
            else:
                print(f"  {'Dashboard Auth':<18} protected by in-memory admin token (hidden in non-TTY output; set GATENX_ADMIN_TOKEN or --lock-settings)")
    print("Press Ctrl+C to stop.")

    stop_event = threading.Event()

    def _handle_signal(signum, frame):
        stop_event.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    try:
        while not stop_event.is_set():
            stop_event.wait(timeout=0.5)
    finally:
        stop_stack(running)
        print("\nGateNx stopped.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
