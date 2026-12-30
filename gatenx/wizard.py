"""Interactive setup wizard (`gatenx --setup`), CA trust manager (`gatenx trust-ca` / `untrust-ca`),
and zero-config agent launcher (`gatenx run --claude | --codex | --opencode | --<cmd>`).

Stdlib only — zero external dependencies.
"""
from __future__ import annotations

import json
import os
import platform
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import webbrowser
from pathlib import Path
from typing import Callable

from gatenx import __version__
from gatenx.config import (
    DASHBOARD_PORT,
    GATEWAY_PORT,
    INTEL_PORT,
    LOG_DIR,
    SCANNER_PORT,
    sanitize_id,
)
from gatenx.scanner import CA_BUNDLE, CA_CERT, CA_KEY, CACHE_DIR, build_ca_bundle, generate_ca
from gatenx.settings import (
    DEFAULT_PROVIDER_ROUTES,
    SETTINGS_PATH,
    load_saved_settings,
    save_settings,
    validate_and_merge_settings,
)

DEFAULT_NO_PROXY = (
    "localhost,127.0.0.1,ollama.com,api.ollama.com,"
    "api.openai.com,api.anthropic.com,openrouter.ai"
)
SCAN_LOCALHOST_NO_PROXY = (
    "ollama.com,api.ollama.com,api.openai.com,api.anthropic.com,openrouter.ai"
)

# ANSI styling (auto-disabled when stdout is not a TTY)
def _use_color() -> bool:
    return sys.stdout.isatty() and os.environ.get("NO_COLOR") is None


def _c(code: str, text: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _use_color() else text


def _ok(msg: str) -> None:
    print(f"  {_c('92', '✓')} {msg}")


def _info(msg: str) -> None:
    print(f"  {_c('96', 'ℹ')} {msg}")


def _warn(msg: str) -> None:
    print(f"  {_c('93', '⚠')} {msg}")


def _err(msg: str) -> None:
    print(f"  {_c('91', '✗')} {msg}", file=sys.stderr)


def _port_open(port: int, host: str = "127.0.0.1", timeout: float = 0.5) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _ca_has_key_cert_sign(ca_path: Path) -> bool:
    """Return True if `ca_path` exists and includes RFC 5280 `Certificate Sign` keyUsage."""
    if not ca_path.exists():
        return False
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(ca_path), "-noout", "-text"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        return "CA:TRUE" in out and "Certificate Sign" in out
    except Exception:
        return ca_path.exists()


def ensure_strict_ca(*, force_renew: bool = False) -> tuple[Path, Path, bool]:
    """Ensure `~/.content-scanner/ca.pem` (RFC 5280 strict) and `ca-bundle.pem` exist.

    Returns `(ca_cert_path, ca_bundle_path, regenerated)`.
    """
    needs_regen = force_renew or not _ca_has_key_cert_sign(CA_CERT)
    if needs_regen:
        generate_ca(force=True)
    else:
        generate_ca(force=False)
        if not CA_BUNDLE.exists():
            build_ca_bundle()
    return CA_CERT, CA_BUNDLE, needs_regen


def build_agent_env(
    *,
    host: str = "127.0.0.1",
    gateway_port: int = GATEWAY_PORT,
    scanner_port: int = SCANNER_PORT,
    use_scanner: bool = True,
    use_gateway: bool = True,
    agent_id: str = "",
    scan_localhost: bool = False,
    ensure_ca: bool = True,
) -> dict[str, str]:
    """Build the environment variable dictionary to protect any CLI agent or tool."""
    clean_agent = sanitize_id(agent_id)
    env: dict[str, str] = {}

    if use_scanner:
        if ensure_ca:
            try:
                ensure_strict_ca(force_renew=False)
            except Exception:
                pass
        proxy_url = (
            f"http://{clean_agent}@{host}:{scanner_port}"
            if clean_agent
            else f"http://{host}:{scanner_port}"
        )
        no_proxy_val = SCAN_LOCALHOST_NO_PROXY if scan_localhost else DEFAULT_NO_PROXY
        env["HTTP_PROXY"] = proxy_url
        env["HTTPS_PROXY"] = proxy_url
        env["http_proxy"] = proxy_url
        env["https_proxy"] = proxy_url
        env["NO_PROXY"] = no_proxy_val
        env["no_proxy"] = no_proxy_val
        if CA_BUNDLE.exists():
            bundle_str = str(CA_BUNDLE)
            env["SSL_CERT_FILE"] = bundle_str
            env["REQUESTS_CA_BUNDLE"] = bundle_str
            env["CURL_CA_BUNDLE"] = bundle_str
        elif CA_CERT.exists():
            cert_str = str(CA_CERT)
            env["SSL_CERT_FILE"] = cert_str
            env["REQUESTS_CA_BUNDLE"] = cert_str
            env["CURL_CA_BUNDLE"] = cert_str
        if CA_CERT.exists():
            env["NODE_EXTRA_CA_CERTS"] = str(CA_CERT)

    if use_gateway:
        gw_base = (
            f"http://{host}:{gateway_port}/a/{clean_agent}"
            if clean_agent
            else f"http://{host}:{gateway_port}"
        )
        env["OPENAI_BASE_URL"] = f"{gw_base}/v1"
        env["ANTHROPIC_BASE_URL"] = gw_base

    return env


def format_export_block(
    *,
    host: str = "127.0.0.1",
    gateway_port: int = GATEWAY_PORT,
    scanner_port: int = SCANNER_PORT,
    use_scanner: bool = True,
    use_gateway: bool = True,
    agent_id: str = "",
    scan_localhost: bool = False,
    docker_format: bool = False,
) -> str:
    """Format ready-to-paste shell `export ...` lines (or Docker `KEY=VALUE` lines)."""
    env = build_agent_env(
        host=host,
        gateway_port=gateway_port,
        scanner_port=scanner_port,
        use_scanner=use_scanner,
        use_gateway=use_gateway,
        agent_id=agent_id,
        scan_localhost=scan_localhost,
        ensure_ca=False,
    )
    # Use portable $HOME paths for shell snippets
    home_str = str(Path.home())
    lines: list[str] = []
    for k, v in env.items():
        if docker_format:
            if k in ("SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE"):
                lines.append(f"{k}=/etc/ssl/certs/gatenx-ca-bundle.pem")
            elif k == "NODE_EXTRA_CA_CERTS":
                lines.append(f"{k}=/etc/ssl/certs/gatenx-ca.pem")
            else:
                lines.append(f"{k}={v}")
        else:
            disp = v.replace(home_str, "$HOME") if v.startswith(home_str) else v
            lines.append(f'export {k}="{disp}"')
    return "\n".join(lines)


# ── `gatenx run --<tool>` CLI Wrapper ────────────────────────────────

RUN_HELP = f"""
GateNx v{__version__} — Run any AI agent or CLI tool protected by GateNx

USAGE:
  gatenx run --claude [claude args...]        Launch Claude Code protected (Scanner + Gateway)
  gatenx run --codex [codex args...]          Launch Codex CLI protected (Scanner + Gateway)
  gatenx run --opencode [opencode args...]    Launch OpenCode protected (Scanner + Gateway)
  gatenx run --<command> [args...]            Launch ANY binary (e.g. --kimi, --python3, --zsh)
  gatenx run -- <command> [args...]           Alternative POSIX separator syntax

OPTIONS (place before --<command>):
  --scanner-only       Inject HTTP/HTTPS Proxy (:8888) + CA bundle only (keep direct LLM API URLs)
  --gateway-only       Inject LLM Gateway (:9099) base URLs only (no HTTP/HTTPS proxy)
  --scan-localhost     Also route localhost/127.0.0.1 HTTP traffic through Scanner (:8888) (for local labs)
  --host <host>        GateNx host (default: 127.0.0.1)
  --agent <id>         Optional agent ID tag for multi-agent log correlation
  --print-env          Print the export commands instead of launching a tool
  -h, --help           Show this help message

EXAMPLES:
  gatenx run --claude
  gatenx run --claude -p "audit this repository"
  gatenx run --codex
  gatenx run --scanner-only --opencode
  gatenx run --scanner-only --scan-localhost --opencode
  gatenx run --agent glm-5.4 --opencode
  gatenx run --print-env
""".strip()


def parse_run_args(argv: list[str]) -> tuple[dict, list[str]]:
    """Parse `gatenx run` options and target command.

    Supports GateNx CLI convention (`gatenx run --claude [args...]`) as well as
    `gatenx run -- claude [args...]` and `gatenx run claude [args...]`.
    """
    opts: dict = {
        "scanner_only": False,
        "gateway_only": False,
        "scan_localhost": False,
        "host": "127.0.0.1",
        "agent": "",
        "print_env": False,
        "help": False,
    }
    cmd: list[str] = []
    i = 0
    n = len(argv)

    while i < n:
        tok = argv[i]
        if tok in ("-h", "--help"):
            opts["help"] = True
            return opts, []
        if tok == "--scanner-only":
            opts["scanner_only"] = True
            i += 1
            continue
        if tok == "--gateway-only":
            opts["gateway_only"] = True
            i += 1
            continue
        if tok == "--scan-localhost":
            opts["scan_localhost"] = True
            i += 1
            continue
        if tok in ("--print-env", "--env"):
            opts["print_env"] = True
            i += 1
            continue
        if tok == "--host" and i + 1 < n:
            opts["host"] = argv[i + 1].strip() or "127.0.0.1"
            i += 2
            continue
        if tok.startswith("--host="):
            opts["host"] = tok.split("=", 1)[1].strip() or "127.0.0.1"
            i += 1
            continue
        if tok == "--agent" and i + 1 < n:
            opts["agent"] = argv[i + 1].strip()
            i += 2
            continue
        if tok.startswith("--agent="):
            opts["agent"] = tok.split("=", 1)[1].strip()
            i += 1
            continue
        if tok == "--":
            cmd = list(argv[i + 1 :])
            break
        if tok.startswith("--") and len(tok) > 2:
            # GateNx CLI convention: `gatenx run --claude`, `gatenx run --opencode`, etc.
            cmd = [tok[2:]] + list(argv[i + 1 :])
            break
        cmd = list(argv[i:])
        break

    return opts, cmd


def run_wrapped_command(
    argv: list[str],
    *,
    exec_fn: Callable[[str, list[str], dict[str, str]], int] | None = None,
) -> int:
    """Execute a target CLI agent with GateNx proxy, CA bundle, and gateway env vars injected."""
    opts, cmd = parse_run_args(argv)
    if opts["help"] or (not cmd and not opts["print_env"]):
        print(RUN_HELP)
        return 0

    if opts["scanner_only"] and opts["gateway_only"]:
        _err("Cannot combine --scanner-only and --gateway-only.")
        return 2

    use_scanner = not opts["gateway_only"]
    use_gateway = not opts["scanner_only"]
    host = opts["host"]

    if opts["print_env"]:
        print(
            format_export_block(
                host=host,
                use_scanner=use_scanner,
                use_gateway=use_gateway,
                agent_id=opts["agent"],
                scan_localhost=opts["scan_localhost"],
            )
        )
        return 0

    binary = cmd[0]
    resolved = shutil.which(binary)
    if resolved is None:
        _err(f"Command '{binary}' not found in PATH.")
        print(f"  Make sure '{binary}' is installed, or run `gatenx run --help` for examples.", file=sys.stderr)
        return 127

    # Warn if GateNx stack isn't listening (non-fatal so user sees clearly why requests might fail)
    down: list[str] = []
    if use_scanner and not _port_open(SCANNER_PORT, host=host):
        down.append(f"Content Scanner ({host}:{SCANNER_PORT})")
    if use_gateway and not _port_open(GATEWAY_PORT, host=host):
        down.append(f"LLM Gateway ({host}:{GATEWAY_PORT})")
    if down:
        print(
            f"[gatenx] WARNING: {', '.join(down)} not reachable. Start GateNx in another terminal (`gatenx`) or run `gatenx --setup`.",
            file=sys.stderr,
        )

    injected = build_agent_env(
        host=host,
        use_scanner=use_scanner,
        use_gateway=use_gateway,
        agent_id=opts["agent"],
        scan_localhost=opts["scan_localhost"],
        ensure_ca=use_scanner,
    )
    child_env = dict(os.environ)
    # Never leak GateNx's own admin / gateway control credentials into protected child agents
    for secret_var in ("GATENX_ADMIN_TOKEN", "GATENX_API_KEY"):
        child_env.pop(secret_var, None)
    child_env.update(injected)

    layers: list[str] = []
    if use_scanner:
        layers.append(f"Scanner :{SCANNER_PORT} + HTTPS CA")
    if use_gateway:
        layers.append(f"Gateway :{GATEWAY_PORT}")
    agent_note = f" [agent={sanitize_id(opts['agent'])}]" if sanitize_id(opts["agent"]) else ""
    print(f"[gatenx] Running '{binary}' protected ({' + '.join(layers)}){agent_note}", file=sys.stderr)

    if exec_fn is not None:
        return exec_fn(resolved, cmd, child_env)

    # Replace current process on POSIX so interactive TUIs (Claude Code, Codex, OpenCode) keep full TTY/signal behavior
    if os.name == "posix":
        os.execvpe(resolved, cmd, child_env)
    proc = subprocess.run(cmd, env=child_env)
    return proc.returncode


# ── `gatenx trust-ca` ────────────────────────────────────────────────

def _is_ca_trusted_in_os(ca_cert: Path) -> bool:
    """Return True if `ca_cert` is already trusted by the host OS trust store."""
    if not ca_cert.exists():
        return False
    sys_name = platform.system()
    try:
        if sys_name == "Darwin":
            res = subprocess.run(
                ["security", "verify-cert", "-c", str(ca_cert)],
                capture_output=True,
                timeout=10,
            )
            return res.returncode == 0
        if sys_name == "Linux":
            dst = Path("/usr/local/share/ca-certificates/gatenx-ca.crt")
            if dst.exists() and dst.read_bytes() == ca_cert.read_bytes():
                res = subprocess.run(
                    ["openssl", "verify", str(ca_cert)],
                    capture_output=True,
                    timeout=10,
                )
                return res.returncode == 0
    except Exception:
        pass
    return False


def _macos_revoke_all_gatenx_cas(keychain: str) -> bool:
    """Enumerate and revoke/delete ALL 'GateNx Security Scanner CA' certificates in macOS Keychain."""
    removed = False
    try:
        res = subprocess.run(
            ["security", "find-certificate", "-a", "-c", "GateNx Security Scanner CA", "-Z", "-p", keychain],
            capture_output=True,
            text=True,
            timeout=30,
        )
        out = res.stdout or ""
    except Exception:
        out = ""

    # Parse every SHA-1 hash and PEM block returned by `security find-certificate -a -Z -p`
    sha1s: list[str] = []
    pems: list[str] = []
    cur_pem: list[str] = []
    in_pem = False
    for line in out.splitlines():
        if line.startswith("SHA-1 hash:"):
            h = line.split(":", 1)[1].strip().upper()
            if len(h) == 40 and all(c in "0123456789ABCDEF" for c in h):
                sha1s.append(h)
        elif "-----BEGIN CERTIFICATE-----" in line:
            in_pem = True
            cur_pem = [line]
        elif "-----END CERTIFICATE-----" in line and in_pem:
            cur_pem.append(line)
            pems.append("\n".join(cur_pem) + "\n")
            cur_pem = []
            in_pem = False
        elif in_pem:
            cur_pem.append(line)

    import tempfile as _tempfile
    for pem_text in pems:
        try:
            with _tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as tf:
                tf.write(pem_text)
                tmp_pem = tf.name
            try:
                for args in (
                    ["security", "remove-trusted-cert", tmp_pem],
                    ["security", "remove-trusted-cert", "-d", tmp_pem],
                ):
                    r = subprocess.run(args, capture_output=True, text=True, timeout=30)
                    if r.returncode == 0:
                        removed = True
            finally:
                try:
                    os.unlink(tmp_pem)
                except OSError:
                    pass
        except Exception:
            pass

    for fp in dict.fromkeys(sha1s):
        try:
            r = subprocess.run(["security", "delete-certificate", "-Z", fp, keychain], capture_output=True, text=True, timeout=30)
            if r.returncode == 0:
                removed = True
        except Exception:
            pass
    return removed


def install_ca_trust(*, force_renew: bool = False, non_interactive: bool = False, quiet_paths: bool = False) -> bool:
    """Ensure RFC 5280 CA + combined bundle exist and install trust in macOS/Linux trust store."""
    # On macOS renewal, revoke and delete ALL previously trusted GateNx CAs BEFORE overwriting CA_CERT
    if force_renew and platform.system() == "Darwin" and not non_interactive:
        keychain = str(Path.home() / "Library/Keychains/login.keychain-db")
        _macos_revoke_all_gatenx_cas(keychain)

    ca_cert, ca_bundle, regen = ensure_strict_ca(force_renew=force_renew)
    if not quiet_paths:
        if regen:
            _ok(f"Generated strict RFC 5280 CA: {ca_cert}")
        else:
            _ok(f"Strict RFC 5280 CA ready: {ca_cert}")
        _ok(f"Combined CA bundle ready: {ca_bundle}")

    if not force_renew and not regen and _is_ca_trusted_in_os(ca_cert):
        _ok("GateNx CA is already trusted in OS trust store.")
        return True

    sys_name = platform.system()
    if sys_name == "Darwin":
        keychain = str(Path.home() / "Library/Keychains/login.keychain-db")
        cmd = ["security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", keychain, str(ca_cert)]
        if non_interactive:
            _warn("CA is not yet trusted in macOS Keychain (non-interactive mode skips GUI prompt).")
            _info("Run `gatenx trust-ca` interactively to install OS trust.")
            return False
        _info("Adding GateNx CA to macOS login keychain (you may see a macOS confirmation prompt)...")
        try:
            res = subprocess.run(cmd, capture_output=True, text=True, timeout=60)
            if res.returncode == 0:
                _ok("GateNx CA trusted in macOS login keychain.")
                return True
            _warn(f"Keychain trust returned exit {res.returncode}: {(res.stderr or res.stdout).strip()[:160]}")
            _info(f"Manual command: {' '.join(cmd)}")
            return False
        except Exception as e:
            _warn(f"Could not auto-trust CA: {e}")
            _info(f"Manual command: {' '.join(cmd)}")
            return False
    elif sys_name == "Linux":
        dst = "/usr/local/share/ca-certificates/gatenx-ca.crt"
        if non_interactive:
            _warn("CA is not yet trusted in Linux trust store (non-interactive mode skips sudo).")
            _info("Run `gatenx trust-ca` interactively to install OS trust.")
            return False
        _info("Installing GateNx CA into Linux system trust store (requires sudo)...")
        try:
            if ca_cert.is_symlink():
                _warn(f"Refusing to install CA certificate from symlink path: {ca_cert}")
                return False
            pem_bytes = ca_cert.read_bytes()
            if (
                len(pem_bytes) > 65536
                or b"-----BEGIN CERTIFICATE-----" not in pem_bytes
                or b"-----END CERTIFICATE-----" not in pem_bytes
            ):
                _warn(f"Refusing to install invalid CA PEM certificate: {ca_cert}")
                return False
            # Stream validated PEM bytes via stdin into `sudo install` so no symlink can be followed
            r1 = subprocess.run(
                ["sudo", "install", "-m", "0644", "/dev/stdin", dst],
                input=pem_bytes,
                timeout=30,
            )
            r2 = subprocess.run(["sudo", "update-ca-certificates"], timeout=30) if r1.returncode == 0 else r1
            if r1.returncode == 0 and r2.returncode == 0:
                _ok("GateNx CA trusted in Linux system trust store.")
                return True
        except Exception as e:
            _warn(f"Could not auto-trust CA: {e}")
        _info(f"Manual commands:\n    sudo install -m 0644 {ca_cert} {dst}\n    sudo update-ca-certificates")
        return False
    else:
        _info(f"Import {ca_cert} into your OS Trusted Root Certification Authorities store.")
        return False


def _ca_sha1_fingerprint(ca_cert: Path) -> str | None:
    """Return the 40-char uppercase SHA-1 fingerprint of `ca_cert`, or None if unavailable."""
    if not ca_cert.exists():
        return None
    try:
        out = subprocess.check_output(
            ["openssl", "x509", "-in", str(ca_cert), "-noout", "-fingerprint", "-sha1"],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        )
        if "=" in out:
            fp = out.split("=", 1)[1].strip().replace(":", "").upper()
            if len(fp) == 40 and all(c in "0123456789ABCDEF" for c in fp):
                return fp
    except Exception:
        pass
    return None


def uninstall_ca_trust(*, non_interactive: bool = False, delete_files: bool = False) -> bool:
    """Remove GateNx CA trust from the macOS/Linux OS trust store (and optionally delete local CA files)."""
    sys_name = platform.system()
    removed_os = False

    if sys_name == "Darwin":
        keychain = str(Path.home() / "Library/Keychains/login.keychain-db")
        fp = _ca_sha1_fingerprint(CA_CERT)
        if non_interactive:
            _warn("Non-interactive mode skips macOS Keychain removal prompt.")
            if CA_CERT.exists():
                _info(f"Manual command: security remove-trusted-cert -d {CA_CERT}")
            return False

        # 1. Enumerate and revoke/delete ALL GateNx CAs in Keychain (even if CA_CERT was rotated or deleted)
        if _macos_revoke_all_gatenx_cas(keychain):
            removed_os = True

        # 2. Also remove trust settings for the current on-disk CA_CERT file if present
        if CA_CERT.exists():
            for args in (
                ["security", "remove-trusted-cert", str(CA_CERT)],
                ["security", "remove-trusted-cert", "-d", str(CA_CERT)],
            ):
                try:
                    res = subprocess.run(args, capture_output=True, text=True, timeout=30)
                    if res.returncode == 0:
                        removed_os = True
                except Exception:
                    pass

        # 3. Delete the CA certificate entry from the login keychain (prefer exact SHA-1 match)
        del_cmd = (
            ["security", "delete-certificate", "-Z", fp, keychain]
            if fp
            else ["security", "delete-certificate", "-c", "GateNx Security Scanner CA", keychain]
        )
        try:
            res = subprocess.run(del_cmd, capture_output=True, text=True, timeout=30)
            if res.returncode == 0:
                removed_os = True
        except Exception as e:
            _warn(f"Could not delete certificate from macOS keychain: {e}")

        if removed_os:
            _ok("Removed GateNx CA trust from macOS login keychain.")
        elif not _is_ca_trusted_in_os(CA_CERT):
            _ok("GateNx CA is not installed in macOS Keychain trust store.")
            removed_os = True
        else:
            _warn("GateNx CA still appears trusted in macOS Keychain.")
            if CA_CERT.exists():
                _info(f"Manual command: security remove-trusted-cert -d {CA_CERT}")
    elif sys_name == "Linux":
        candidates = [
            (Path("/usr/local/share/ca-certificates/gatenx-ca.crt"), ["sudo", "update-ca-certificates", "--fresh"]),
            (Path("/etc/pki/ca-trust/source/anchors/gatenx-ca.crt"), ["sudo", "update-ca-trust", "extract"]),
        ]
        found = [(p, cmd) for p, cmd in candidates if p.exists()]
        if not found:
            _ok("GateNx CA is not installed in Linux system trust store.")
            removed_os = True
        elif non_interactive:
            _warn("Non-interactive mode skips sudo for Linux trust store removal.")
            for p, cmd in found:
                _info(f"Manual commands:\n    sudo rm -f {p}\n    {' '.join(cmd)}")
            return False
        else:
            all_ok = True
            for p, update_cmd in found:
                try:
                    r1 = subprocess.run(["sudo", "rm", "-f", str(p)], timeout=30)
                    r2 = subprocess.run(update_cmd, timeout=30) if r1.returncode == 0 else r1
                    if r1.returncode != 0 or r2.returncode != 0:
                        all_ok = False
                except Exception as e:
                    _warn(f"Could not remove {p}: {e}")
                    all_ok = False
            removed_os = all_ok
            if removed_os:
                _ok("Removed GateNx CA from Linux system trust store.")
    else:
        _info("Remove 'GateNx Security Scanner CA' from your OS Trusted Root Certification Authorities store.")

    if delete_files:
        deleted = 0
        for p in (CA_CERT, CA_KEY, CA_BUNDLE):
            try:
                if p.exists():
                    p.unlink()
                    deleted += 1
            except OSError as e:
                _warn(f"Could not remove {p}: {e}")
        if CACHE_DIR.exists():
            for leaf in CACHE_DIR.glob("*"):
                try:
                    leaf.unlink()
                    deleted += 1
                except OSError:
                    pass
        _ok(f"Deleted {deleted} local GateNx CA/leaf file(s) under {CA_CERT.parent}.")

    return removed_os


def cli_trust_ca(argv: list[str]) -> int:
    if any(a in ("-h", "--help") for a in argv):
        print(
            "Usage: gatenx trust-ca [--renew]\n\n"
            "Generates (or upgrades) the RFC 5280 GateNx HTTPS Scanner CA + combined ca-bundle.pem\n"
            "and installs trust into your macOS Keychain or Linux system trust store.\n"
            "To revoke OS trust later, run: gatenx untrust-ca"
        )
        return 0
    force = "--renew" in argv or "--force" in argv
    ok = install_ca_trust(force_renew=force)
    return 0 if ok else 1


def cli_untrust_ca(argv: list[str]) -> int:
    if any(a in ("-h", "--help") for a in argv):
        print(
            "Usage: gatenx untrust-ca [--delete-files]\n\n"
            "Removes the GateNx HTTPS Scanner CA from your macOS Keychain or Linux system trust store.\n"
            "Pass --delete-files to also delete ~/.content-scanner/ca.pem, ca.key, ca-bundle.pem, and cached leaf certs."
        )
        return 0
    delete_files = "--delete-files" in argv or "--purge" in argv
    ok = uninstall_ca_trust(delete_files=delete_files)
    return 0 if ok else 1


# ── `gatenx --setup` Interactive Onboarding Wizard ───────────────────

def _prompt(text: str, default: str = "", *, non_interactive: bool = False) -> str:
    if non_interactive:
        return default
    try:
        ans = input(text).strip()
        return ans if ans else default
    except (EOFError, KeyboardInterrupt):
        print("")
        return default


def _prompt_yn(text: str, default: bool = True, *, non_interactive: bool = False) -> bool:
    hint = "Y/n" if default else "y/N"
    if non_interactive:
        return default
    ans = _prompt(f"{text} [{hint}]: ", "y" if default else "n", non_interactive=False).lower()
    if ans in ("y", "yes", "s", "sim"):
        return True
    if ans in ("n", "no", "nao", "não"):
        return False
    return default


def _detect_shell_rc() -> Path:
    shell = os.environ.get("SHELL", "")
    if "zsh" in shell or platform.system() == "Darwin":
        return Path.home() / ".zshrc"
    return Path.home() / ".bashrc"


def _persist_env_to_shell_rc(rc_path: Path, export_block: str) -> None:
    start_marker = "# >>> GateNx Security Gateway >>>"
    end_marker = "# <<< GateNx Security Gateway <<<"
    section = f"{start_marker}\n{export_block}\n{end_marker}\n"
    existing = rc_path.read_text(encoding="utf-8") if rc_path.exists() else ""
    if start_marker in existing and end_marker in existing:
        before = existing.split(start_marker, 1)[0]
        after = existing.split(end_marker, 1)[1].lstrip("\n")
        updated = before + section + after
    else:
        sep = "\n" if existing and not existing.endswith("\n") else ""
        updated = existing + sep + "\n" + section
    rc_path.write_text(updated, encoding="utf-8")


def _verify_live_https_mitm(proxy_host: str = "127.0.0.1", scanner_port: int = SCANNER_PORT) -> tuple[bool, str]:
    """Perform a live strict-TLS HTTPS probe through GateNx Scanner (:8888) to verify MITM works."""
    cafile = str(CA_BUNDLE if CA_BUNDLE.exists() else CA_CERT)
    ctx = ssl.create_default_context(cafile=cafile)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"https": f"http://{proxy_host}:{scanner_port}"}),
        urllib.request.HTTPSHandler(context=ctx),
    )
    last_err = ""
    for test_url in ("https://www.google.com", "https://example.com"):
        try:
            req = urllib.request.Request(test_url, method="HEAD", headers={"User-Agent": f"GateNx-Setup/{__version__}"})
            with opener.open(req, timeout=12) as r:
                rid = r.headers.get("X-GateNx-Request-Id", "")
                return True, f"{test_url} -> HTTP {r.status} (X-GateNx-Request-Id={rid or 'ok'})"
        except urllib.error.HTTPError as e:
            rid = e.headers.get("X-GateNx-Request-Id", "")
            if rid or e.code in (200, 301, 302, 405):
                return True, f"{test_url} -> HTTP {e.code} (X-GateNx-Request-Id={rid or 'ok'})"
            last_err = f"{test_url}: HTTP {e.code}"
        except Exception as e:
            last_err = f"{test_url}: {e}"
    return False, last_err or "HTTPS probe failed"


def _verify_dashboard(host: str = "127.0.0.1", port: int = DASHBOARD_PORT, *, admin_token: str | None = None) -> tuple[bool, dict]:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    tok = (admin_token if admin_token is not None else os.environ.get("GATENX_ADMIN_TOKEN", "")).strip()
    if tok:
        try:
            req = urllib.request.Request(
                f"http://{host}:{port}/api/summary",
                headers={"X-GateNx-Admin-Token": tok},
            )
            with opener.open(req, timeout=5) as r:
                if r.status == 200:
                    data = json.loads(r.read().decode("utf-8", errors="replace"))
                    return True, data if isinstance(data, dict) else {}
        except Exception:
            pass
    try:
        with opener.open(f"http://{host}:{port}/health", timeout=5) as r:
            if r.status == 200:
                data = json.loads(r.read().decode("utf-8", errors="replace"))
                return True, data if isinstance(data, dict) else {}
    except Exception:
        pass
    return False, {}


def _hot_reload_running_dashboard(cfg: dict, admin_token: str | None = None) -> bool:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    tok = (admin_token if admin_token is not None else os.environ.get("GATENX_ADMIN_TOKEN", "")).strip()
    headers = {"Content-Type": "application/json", "X-GateNx-CSRF": "1"}
    if tok:
        headers["X-GateNx-Admin-Token"] = tok
    try:
        req = urllib.request.Request(
            f"http://127.0.0.1:{DASHBOARD_PORT}/api/settings",
            data=json.dumps(cfg).encode("utf-8"),
            method="POST",
            headers=headers,
        )
        with opener.open(req, timeout=5) as r:
            return r.status == 200
    except Exception:
        return False


def run_setup_wizard(*, non_interactive: bool = False, open_browser: bool = True) -> int:
    """Interactive end-to-end onboarding wizard (`gatenx --setup`)."""
    print("")
    print(_c("96", "========================================================"))
    print(_c("1", f"  GateNx v{__version__} — Interactive Setup Wizard"))
    print("  Zero-Trust Prompt-Injection, MCP & HTTPS Artifact Shield")
    print(_c("96", "========================================================"))
    print("")

    # ── Step 1: Target environment ───────────────────────────────────
    print(_c("1", "Step 1/6 — Which environment / agents will you protect?"))
    print("  [1] All agents & terminals (recommended — 100% agnostic)")
    print("  [2] Claude Code")
    print("  [3] Codex CLI")
    print("  [4] OpenCode")
    print("  [5] Docker / Containerized Agents")
    env_choice = _prompt("Select [1-5] (default 1): ", "1", non_interactive=non_interactive)
    env_map = {"1": "all", "2": "claude", "3": "codex", "4": "opencode", "5": "docker"}
    env_kind = env_map.get(env_choice, "all")
    is_docker = env_kind == "docker"
    target_host = "host.docker.internal" if is_docker else "127.0.0.1"
    _ok(f"Environment selected: {env_kind} (host={target_host})")
    print("")

    # ── Step 2: Policy preset + Ollama d3 auto-detection ─────────────
    print(_c("1", "Step 2/6 — Policy Preset & Ollama d3 Decision Model"))
    print("  [1] strict   (recommended — enforces tool-output neutralization, spotlighting & strict artifact blocking)")
    print("  [2] balanced (low-latency async audit, sanitizes .git/AWS/SSH/kubeconfig & blocks RCE artifacts)")
    print("  [3] monitor  (observe & log only — safe initial rollout)")
    mode_choice = _prompt("Select preset [1-3] (default 1): ", "1", non_interactive=non_interactive)
    mode_val = {"1": "strict", "2": "balanced", "3": "monitor"}.get(mode_choice, "strict")

    from gatenx import intel as _intel

    detected_d3 = _intel.detect_d3_model(timeout=2.0)
    installed_d3 = [m for m in _intel.list_ollama_models(timeout=2.0) if "d3" in m.lower()]
    if detected_d3:
        _ok(f"Auto-detected Ollama d3 model: {detected_d3} (available: {', '.join(installed_d3)})")
    else:
        _warn("No Ollama d3 model detected locally (optional: run `ollama pull d3:2b`). Neural + 10 signatures + Artifact Shield still work.")

    cur = load_saved_settings()
    patch: dict = {
        "mode": mode_val,
        "gateway": {"model_routes": {**DEFAULT_PROVIDER_ROUTES, **(cur.get("gateway", {}).get("model_routes") or {})}},
    }
    if detected_d3:
        patch["intel"] = {"d3_model": detected_d3}
    merged, errs = validate_and_merge_settings(cur, patch)
    if not errs:
        save_settings(merged)
        _ok(f"Saved configuration -> {SETTINGS_PATH} (mode={merged['mode']}, d3_model={merged['intel']['d3_model']})")
        if _port_open(DASHBOARD_PORT):
            if _hot_reload_running_dashboard(merged):
                _ok("Hot-reloaded settings into running GateNx instance.")
            else:
                _info("Settings saved to disk; restart GateNx or save via the authenticated Dashboard URL to apply immediately.")
    else:
        _warn(f"Settings merge warnings: {', '.join(errs)}")
    print("")

    # ── Step 3: HTTPS CA Certificate & Trust Store ───────────────────
    print(_c("1", "Step 3/6 — HTTPS Scanner CA Certificate"))
    ca_cert, ca_bundle, regen = ensure_strict_ca(force_renew=False)
    _ok(f"CA cert:   {ca_cert} ({'newly generated' if regen else 'RFC 5280 verified'})")
    _ok(f"CA bundle: {ca_bundle} (system roots + GateNx CA)")
    if not is_docker:
        _info("`gatenx run` already injects ca-bundle.pem per process — OS-wide trust is optional (only needed for apps ignoring SSL_CERT_FILE).")
        if _prompt_yn("Install GateNx CA into your OS trust store (optional)?", default=False, non_interactive=non_interactive):
            install_ca_trust(force_renew=False, non_interactive=non_interactive, quiet_paths=True)
        else:
            _info("Skipped OS trust store install. Run `gatenx trust-ca` (or `gatenx untrust-ca` to remove) anytime.")
    else:
        _info("For Docker containers, mount ~/.content-scanner/ca-bundle.pem -> /etc/ssl/certs/gatenx-ca-bundle.pem.")
    print("")

    # ── Step 4: Ensure GateNx Stack is Running ───────────────────────
    print(_c("1", "Step 4/6 — GateNx Services Check"))
    wizard_admin_token: str | None = None
    wizard_api_key: str | None = None
    all_up = all(_port_open(p) for p in (GATEWAY_PORT, SCANNER_PORT, INTEL_PORT, DASHBOARD_PORT))
    if all_up:
        _ok(f"GateNx is running (Gateway :{GATEWAY_PORT}, Scanner :{SCANNER_PORT}, Intel :{INTEL_PORT}, Dashboard :{DASHBOARD_PORT})")
    else:
        if _prompt_yn("GateNx is not running. Start GateNx in the background now?", default=True, non_interactive=non_interactive):
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(LOG_DIR, 0o700)
            except OSError:
                pass
            log_file = LOG_DIR / "gatenx-wizard.log"
            # On macOS (Docker Desktop) 127.0.0.1 is sufficient for host.docker.internal.
            # Never silently bind unauthenticated proxies to 0.0.0.0 without warning + API key.
            bind_host = "127.0.0.1"
            if is_docker and platform.system() != "Darwin":
                _warn("Docker containers on Linux need a reachable bridge bind address.")
                if _prompt_yn(
                    f"Bind Gateway (:{GATEWAY_PORT}) & Scanner (:{SCANNER_PORT}) to 0.0.0.0 with an auto-generated GATENX_API_KEY?",
                    default=False,
                    non_interactive=non_interactive,
                ):
                    bind_host = "0.0.0.0"
                    wizard_api_key = os.environ.get("GATENX_API_KEY", "").strip() or secrets.token_urlsafe(24)
            wizard_admin_token = os.environ.get("GATENX_ADMIN_TOKEN", "").strip() or secrets.token_urlsafe(32)
            daemon_env = dict(os.environ)
            daemon_env["GATENX_ADMIN_TOKEN"] = wizard_admin_token
            # Never write plaintext admin token into gatenx-wizard.log on disk
            daemon_env["GATENX_SUPPRESS_TOKEN_STDOUT"] = "1"
            if wizard_api_key:
                daemon_env["GATENX_API_KEY"] = wizard_api_key
            o_flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(str(log_file), o_flags, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except (AttributeError, OSError):
                pass
            with os.fdopen(fd, "ab") as lf:
                proc = subprocess.Popen(
                    [sys.executable, "-u", "-m", "gatenx", "--host", bind_host],
                    stdout=lf,
                    stderr=subprocess.STDOUT,
                    stdin=subprocess.DEVNULL,
                    env=daemon_env,
                    start_new_session=True,
                )
            _info(f"Started GateNx (PID {proc.pid}, bind={bind_host}, log {log_file}); waiting for services...")
            ready = False
            for _ in range(30):
                if all(_port_open(p) for p in (GATEWAY_PORT, SCANNER_PORT, INTEL_PORT, DASHBOARD_PORT)):
                    ready = True
                    break
                time.sleep(0.5)
            if ready:
                _ok("All 4 GateNx layers are ACTIVE.")
                all_up = True
            else:
                _warn(f"Services are still starting — check {log_file}.")
        else:
            _info("Start GateNx anytime with: gatenx")
    print("")

    # ── Step 5: Live HTTPS MITM Verification ─────────────────────────
    print(_c("1", "Step 5/6 — Live HTTPS Inspection Test (google.com)"))
    if _port_open(SCANNER_PORT):
        ok_https, detail_https = _verify_live_https_mitm("127.0.0.1", SCANNER_PORT)
        if ok_https:
            _ok(f"HTTPS MITM verified: {detail_https}")
        else:
            _warn(f"HTTPS probe did not succeed: {detail_https}")
            _info("If you are offline, retry once connected with: gatenx run --curl -sI https://www.google.com")
    else:
        _warn(f"Scanner (:{SCANNER_PORT}) is not running — skipped live HTTPS probe.")
    print("")

    # ── Step 6: Validate Dashboard & Open in Browser ─────────────────
    print(_c("1", "Step 6/6 — Security Console Validation"))
    dash_url = f"http://127.0.0.1:{DASHBOARD_PORT}"
    ok_dash, summary = _verify_dashboard("127.0.0.1", DASHBOARD_PORT, admin_token=wizard_admin_token)
    if ok_dash:
        _ok(f"Dashboard healthy at {dash_url}")
        if wizard_admin_token and sys.stdout.isatty():
            _info(f"Dashboard Admin Token (paste into Settings tab): {wizard_admin_token}")
        if wizard_api_key and sys.stdout.isatty():
            _info(f"Proxy API Key (GATENX_API_KEY): {wizard_api_key}")
        for layer in summary.get("layers", []):
            st = _c("92", "ACTIVE") if layer.get("active") else _c("91", "DOWN")
            print(f"      {layer.get('name', '?'):<20} [{st}] :{layer.get('port')} — {layer.get('detail', '')}")
        if open_browser and not non_interactive and _prompt_yn(f"Open Security Console ({dash_url}) in your browser?", default=True):
            try:
                # Never pass plaintext admin token in URL query string via webbrowser.open()
                webbrowser.open(dash_url)
                _ok(f"Opened {dash_url}")
            except Exception:
                _info(f"Open manually: {dash_url}")
    else:
        _warn(f"Dashboard not reachable at {dash_url}")
    print("")

    # ── Final Copy & Paste Instructions & Optional Shell Persistence ─
    export_block = format_export_block(
        host=target_host,
        use_scanner=True,
        use_gateway=True,
        docker_format=is_docker,
    )
    print(_c("96", "========================================================"))
    print(_c("1", "  Ready! How to run your agents with GateNx"))
    print(_c("96", "========================================================"))
    print("")
    if not is_docker:
        print(_c("1", "Option A — One-command launcher (recommended, zero shell pollution):"))
        if env_kind == "claude":
            print("    gatenx run --claude")
        elif env_kind == "codex":
            print("    gatenx run --codex")
        elif env_kind == "opencode":
            print("    gatenx run --opencode")
            print("    # Or scanner-only (if OpenCode talks directly to Ollama Cloud):")
            print("    gatenx run --scanner-only --opencode")
        else:
            print("    gatenx run --claude")
            print("    gatenx run --codex")
            print("    gatenx run --opencode")
            print("    gatenx run --<any-cli-tool> [args...]")
        print("")
        print(_c("1", "Option B — Copy & paste into any terminal before running an agent:"))
        print("")
        for line in export_block.splitlines():
            print(f"    {line}")
        print("")
        rc_path = _detect_shell_rc()
        print(_c("1", f"Option C — Persist permanently in {rc_path}:"))
        print(f"    Append the block above to {rc_path} and run: source {rc_path}")
        print("    (Note: when GateNx is stopped, unset HTTP_PROXY/HTTPS_PROXY or use Option A `gatenx run` instead.)")
        print("")
        if not non_interactive and _prompt_yn(f"Append these exports persistently to {rc_path} now?", default=False):
            _persist_env_to_shell_rc(rc_path, export_block)
            _ok(f"Updated {rc_path}. Run `source {rc_path}` to activate in this terminal.")
    else:
        print(_c("1", "Docker / Container Environment Variables:"))
        print("")
        for line in export_block.splitlines():
            print(f"    {line}")
        print("")
        print("  Mount the combined CA bundle into your container:")
        print("    -v ~/.content-scanner/ca-bundle.pem:/etc/ssl/certs/gatenx-ca-bundle.pem:ro")
        print("    -v ~/.content-scanner/ca.pem:/etc/ssl/certs/gatenx-ca.pem:ro")

    print("")
    print(f"  Dashboard:  {dash_url}")
    print("  CLI Help:   gatenx --help  |  gatenx run --help")
    print("")
    return 0
