"""Persistent runtime settings store (stdlib only, zero secrets stored).

Stores user-configured policy & routing settings from the Dashboard Web UI in
`<GATENX_DATA_DIR>/settings.json` (default `~/.gatenx/settings.json`, or `/data/settings.json`
inside Docker) with atomic writes, then hot-reloads Gateway, Threat Intel, and Content Scanner.

Security invariant:
  - GateNx NEVER stores upstream LLM API keys (OpenAI, Anthropic, OpenRouter, etc.).
  - Callers keep their own credentials and pass them via standard Authorization / x-api-key headers;
    GateNx only routes URLs transparently so the gateway itself is never a credential vault.
"""
from __future__ import annotations

import copy
import json
import os
import tempfile
import threading
from pathlib import Path
from typing import Any

from gatenx.config import DATA_DIR, OLLAMA_URL
from gatenx.policy import PRESETS, apply_env_overrides, load_policy

SETTINGS_PATH = DATA_DIR / "settings.json"
_SETTINGS_LOCK = threading.Lock()

# Zero-trust default LLM provider routes (URL routing only — GateNx NEVER stores API keys).
# Callers keep their own credentials in standard Authorization / x-api-key headers.
DEFAULT_PROVIDER_ROUTES: dict[str, str] = {
    "claude": "https://api.anthropic.com",
    "gpt": "https://api.openai.com",
    "o1": "https://api.openai.com",
    "o3": "https://api.openai.com",
    "o4": "https://api.openai.com",
    "anthropic/": "https://openrouter.ai/api",
    "openai/": "https://openrouter.ai/api",
    "deepseek/": "https://openrouter.ai/api",
    "google/": "https://openrouter.ai/api",
    "qwen/": "https://openrouter.ai/api",
    "moonshotai/": "https://openrouter.ai/api",
    "z-ai/": "https://openrouter.ai/api",
}


def _is_valid_http_url(url: str) -> bool:
    u = (url or "").strip()
    return u.startswith(("http://", "https://")) and " " not in u and len(u) <= 512


def default_settings() -> dict[str, Any]:
    pol = load_policy()
    default_upstream = os.environ.get("GATENX_UPSTREAM", OLLAMA_URL).rstrip("/")
    allow_priv = os.environ.get("SCANNER_ALLOW_PRIVATE", "0").lower() in ("1", "true", "yes")

    routes: dict[str, str] = dict(DEFAULT_PROVIDER_ROUTES)
    raw_routes = os.environ.get("MODEL_ROUTES", "").strip()
    if raw_routes:
        try:
            parsed = json.loads(raw_routes)
            if isinstance(parsed, dict):
                for k, v in parsed.items():
                    if k != "default" and isinstance(k, str) and isinstance(v, str) and _is_valid_http_url(v):
                        routes[k] = v.rstrip("/")
        except (json.JSONDecodeError, TypeError):
            pass

    bypass = list(pol.get("scanner", {}).get("bypass_domains") or [])
    for dom in ("api.openai.com", "api.anthropic.com", "openrouter.ai", "ollama.com", "api.ollama.com"):
        if dom not in bypass:
            bypass.append(dom)

    art = copy.deepcopy(pol.get("scanner", {}).get("artifact_shield") or {})
    return {
        "mode": pol.get("mode", "strict"),
        "profile": pol.get("profile", "generic"),
        "gateway": {
            "assessment_mode": pol["gateway"].get("assessment_mode", "enforce"),
            "inject_directive": bool(pol["gateway"].get("inject_directive", True)),
            "spotlighting": bool(pol["gateway"].get("spotlighting", True)),
            "outbound_audit": bool(pol["gateway"].get("outbound_audit", True)),
            "pii_redaction": bool(pol["gateway"].get("pii_redaction", False)),
            "rate_limit_rpm": int(pol["gateway"].get("rate_limit_rpm", 0)),
            "default_upstream": default_upstream,
            "model_routes": routes,
        },
        "scanner": {
            "use_intel": bool(pol["scanner"].get("use_intel", True)),
            "strip_enabled": bool(pol["scanner"].get("strip_enabled", True)),
            "allow_private": allow_priv,
            "bypass_domains": bypass,
            "artifact_shield": {
                "enabled": bool(art.get("enabled", True)),
                "action_mode": str(art.get("action_mode", "strict")),
                "block_pickles": bool(art.get("block_pickles", True)),
                "strip_pyc": bool(art.get("strip_pyc", True)),
                "sanitize_git_config": bool(art.get("sanitize_git_config", True)),
                "block_native_binaries": bool(art.get("block_native_binaries", True)),
                "block_sdk_hooks": bool(art.get("block_sdk_hooks", True)),
            },
        },
        "intel": {
            "d3_model": os.environ.get("GATENX_D3_MODEL", "d3:2b"),
            "ollama_url": OLLAMA_URL,
            "fast_path_threshold": float(pol["intel"].get("fast_path_threshold", 0.08)),
        },
    }


def _deep_merge(base: dict, override: dict) -> dict:
    out = copy.deepcopy(base)
    for k, v in (override or {}).items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def validate_and_merge_settings(current: dict[str, Any], incoming: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Strictly validate incoming settings payload and merge over current settings."""
    errors: list[str] = []
    if not isinstance(incoming, dict):
        return current, ["Settings payload must be a JSON object"]

    merged = copy.deepcopy(current)

    if "mode" in incoming:
        m = str(incoming["mode"]).strip().lower()
        if m not in PRESETS:
            errors.append(f"Invalid mode '{m}' (must be monitor, balanced, or strict)")
        else:
            merged["mode"] = m
            preset = PRESETS[m]
            inc_gw = incoming.get("gateway") if isinstance(incoming.get("gateway"), dict) else {}
            inc_sc = incoming.get("scanner") if isinstance(incoming.get("scanner"), dict) else {}
            inc_ash = inc_sc.get("artifact_shield") if isinstance(inc_sc.get("artifact_shield"), dict) else {}
            inc_ic = incoming.get("intel") if isinstance(incoming.get("intel"), dict) else {}
            # Reset ALL preset-controlled security toggles unless explicitly overridden by caller
            if "assessment_mode" not in inc_gw:
                merged["gateway"]["assessment_mode"] = preset["gateway"]["assessment_mode"]
            if "spotlighting" not in inc_gw:
                merged["gateway"]["spotlighting"] = bool(preset["gateway"]["spotlighting"])
            if "use_intel" not in inc_sc:
                merged["scanner"]["use_intel"] = bool(preset["scanner"]["use_intel"])
            if "strip_enabled" not in inc_sc:
                merged["scanner"]["strip_enabled"] = bool(preset["scanner"]["strip_enabled"])
            if "enabled" not in inc_ash:
                merged["scanner"]["artifact_shield"]["enabled"] = bool(preset["scanner"]["artifact_shield"]["enabled"])
            if "action_mode" not in inc_ash:
                merged["scanner"]["artifact_shield"]["action_mode"] = preset["scanner"]["artifact_shield"]["action_mode"]
            if "block_sdk_hooks" not in inc_ash:
                merged["scanner"]["artifact_shield"]["block_sdk_hooks"] = bool(preset["scanner"]["artifact_shield"]["block_sdk_hooks"])
            if "fast_path_threshold" not in inc_ic:
                merged["intel"]["fast_path_threshold"] = float(preset["intel"]["fast_path_threshold"])

    if "profile" in incoming:
        prof = str(incoming["profile"]).strip().lower()
        if prof not in ("generic", "pentest"):
            errors.append(f"Invalid profile '{prof}' (must be generic or pentest)")
        else:
            merged["profile"] = prof

    if isinstance(incoming.get("gateway"), dict):
        gw = incoming["gateway"]
        if "assessment_mode" in gw:
            am = str(gw["assessment_mode"]).strip().lower()
            if am not in ("async_audit", "sync_audit", "enforce"):
                errors.append(f"Invalid assessment_mode '{am}'")
            else:
                merged["gateway"]["assessment_mode"] = am
        for bkey in ("inject_directive", "spotlighting", "outbound_audit", "pii_redaction"):
            if bkey in gw:
                merged["gateway"][bkey] = bool(gw[bkey])
        if "rate_limit_rpm" in gw:
            try:
                rpm = int(gw["rate_limit_rpm"])
                if rpm < 0 or rpm > 100_000:
                    errors.append("rate_limit_rpm must be between 0 and 100000")
                else:
                    merged["gateway"]["rate_limit_rpm"] = rpm
            except (TypeError, ValueError):
                errors.append("rate_limit_rpm must be an integer")
        if "default_upstream" in gw:
            up = str(gw["default_upstream"]).strip().rstrip("/")
            if not _is_valid_http_url(up):
                errors.append("default_upstream must be a valid http:// or https:// URL")
            else:
                merged["gateway"]["default_upstream"] = up
        if "model_routes" in gw:
            mr = gw["model_routes"]
            if not isinstance(mr, dict):
                errors.append("model_routes must be an object mapping prefix -> URL")
            else:
                clean_routes: dict[str, str] = {}
                for k, v in mr.items():
                    ks = str(k).strip()
                    vs = str(v).strip().rstrip("/")
                    if not ks or ks == "default":
                        continue
                    if not _is_valid_http_url(vs):
                        errors.append(f"Invalid route URL for prefix '{ks}'")
                    else:
                        clean_routes[ks] = vs
                merged["gateway"]["model_routes"] = clean_routes

    # Drop any legacy secret fields so GateNx never persists API keys on disk
    merged.pop("openrouter", None)

    if isinstance(incoming.get("scanner"), dict):
        sc = incoming["scanner"]
        for bkey in ("use_intel", "strip_enabled", "allow_private"):
            if bkey in sc:
                merged["scanner"][bkey] = bool(sc[bkey])
        if "bypass_domains" in sc and isinstance(sc["bypass_domains"], list):
            merged["scanner"]["bypass_domains"] = [
                str(d).strip().lower() for d in sc["bypass_domains"] if str(d).strip()
            ][:100]
        if isinstance(sc.get("artifact_shield"), dict):
            ash = sc["artifact_shield"]
            if "action_mode" in ash:
                am = str(ash["action_mode"]).strip().lower()
                if am not in ("monitor", "sanitize", "strict"):
                    errors.append(f"Invalid artifact_shield.action_mode '{am}'")
                else:
                    merged["scanner"]["artifact_shield"]["action_mode"] = am
            for bkey in (
                "enabled", "block_pickles", "strip_pyc",
                "sanitize_git_config", "block_native_binaries", "block_sdk_hooks",
            ):
                if bkey in ash:
                    merged["scanner"]["artifact_shield"][bkey] = bool(ash[bkey])

    if isinstance(incoming.get("intel"), dict):
        ic = incoming["intel"]
        if "d3_model" in ic and str(ic["d3_model"]).strip():
            merged["intel"]["d3_model"] = str(ic["d3_model"]).strip()[:120]
        if "ollama_url" in ic:
            ou = str(ic["ollama_url"]).strip().rstrip("/")
            if not _is_valid_http_url(ou):
                errors.append("intel.ollama_url must be a valid http:// or https:// URL")
            else:
                merged["intel"]["ollama_url"] = ou
        if "fast_path_threshold" in ic:
            try:
                fp = float(ic["fast_path_threshold"])
                if not (0.0 <= fp <= 1.0):
                    errors.append("intel.fast_path_threshold must be between 0.0 and 1.0")
                else:
                    merged["intel"]["fast_path_threshold"] = round(fp, 3)
            except (TypeError, ValueError):
                errors.append("intel.fast_path_threshold must be a number")

    return merged, errors


def load_saved_settings(path: Path | None = None) -> dict[str, Any]:
    """Load effective settings by validating persisted `settings.json` against safe defaults.

    Never crashes on corrupted/tampered values and never accepts non-http(s) upstreams or
    non-numeric thresholds from disk.
    """
    target = path or SETTINGS_PATH
    base = default_settings()
    with _SETTINGS_LOCK:
        if not target.exists():
            return base
        try:
            raw = json.loads(target.read_text(encoding="utf-8"))
        except Exception:
            return base
        if not isinstance(raw, dict):
            return base
        merged, errs = validate_and_merge_settings(base, raw)
        if not errs:
            return merged
        # Granular per-section recovery: keep valid sections while rejecting tampered fields
        recovered = copy.deepcopy(base)
        for top_key in ("mode", "profile"):
            if top_key in raw:
                cand, ce = validate_and_merge_settings(recovered, {top_key: raw[top_key]})
                if not ce:
                    recovered = cand
        for section in ("gateway", "scanner", "intel"):
            sec_val = raw.get(section)
            if isinstance(sec_val, dict):
                for sk, sv in sec_val.items():
                    cand, ce = validate_and_merge_settings(recovered, {section: {sk: sv}})
                    if not ce:
                        recovered = cand
                    elif section == "gateway" and sk == "model_routes" and isinstance(sv, dict):
                        # Keep valid http(s) routes while dropping poisoned entries
                        clean_routes = {}
                        for rk, rv in sv.items():
                            ks = str(rk).strip()
                            if not ks or ks == "default":
                                continue
                            if _is_valid_http_url(str(rv)):
                                clean_routes[ks] = str(rv).strip().rstrip("/")
                        if clean_routes:
                            recovered["gateway"]["model_routes"].update(clean_routes)
        return recovered


def save_settings(settings: dict[str, Any], path: Path | None = None) -> None:
    """Atomically persist settings to disk with 0600 permissions."""
    target = path or SETTINGS_PATH
    with _SETTINGS_LOCK:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".settings.", suffix=".tmp", dir=str(target.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(settings, f, indent=2, ensure_ascii=False)
                f.write("\n")
            os.chmod(tmp_name, 0o600)
            os.replace(tmp_name, target)
        except Exception:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


def redact_settings_for_api(settings: dict[str, Any]) -> dict[str, Any]:
    """Return a JSON-safe copy of settings (strips any legacy secret fields)."""
    pub = copy.deepcopy(settings)
    pub.pop("openrouter", None)
    return pub


def build_policy_from_settings(settings: dict[str, Any], *, honor_env: bool = True) -> dict[str, Any]:
    """Convert a persisted settings dict into the full runtime policy dict.

    When `honor_env=True` (startup default), explicit environment variables (such as
    `GATENX_ENFORCE_USER`, `GATENX_MODE`, `GATENX_SPOTLIGHT`, `GATENX_REDACT_PII`, `GATENX_RPM`)
    retain highest precedence over `settings.json`.
    """
    env_mode = os.environ.get("GATENX_MODE", "").strip().lower() if honor_env else ""
    mode = env_mode if env_mode in PRESETS else str(settings.get("mode", "strict")).lower()
    if mode not in PRESETS:
        mode = "strict"
    pol = copy.deepcopy(PRESETS[mode])
    pol["mode"] = mode
    pol["profile"] = str(settings.get("profile", "generic")).lower()

    # Only overlay settings.json toggles if GATENX_MODE did not explicitly switch preset
    settings_mode = str(settings.get("mode", "strict")).lower()
    mode_overridden = bool(env_mode and env_mode in PRESETS and env_mode != settings_mode)

    gw = settings.get("gateway", {})
    for k in ("assessment_mode", "inject_directive", "spotlighting", "outbound_audit", "pii_redaction", "rate_limit_rpm", "enforce_user_role"):
        if k in gw:
            if mode_overridden and k in ("assessment_mode", "spotlighting"):
                continue
            pol["gateway"][k] = gw[k]

    sc = settings.get("scanner", {})
    for k in ("use_intel", "strip_enabled", "bypass_domains"):
        if k in sc:
            if mode_overridden and k in ("use_intel", "strip_enabled"):
                continue
            pol["scanner"][k] = copy.deepcopy(sc[k])
    if isinstance(sc.get("artifact_shield"), dict):
        if mode_overridden:
            ash_copy = {
                k: v for k, v in sc["artifact_shield"].items()
                if k not in ("enabled", "action_mode", "block_sdk_hooks")
            }
            pol["scanner"]["artifact_shield"] = _deep_merge(
                pol["scanner"].get("artifact_shield", {}), ash_copy
            )
        else:
            pol["scanner"]["artifact_shield"] = _deep_merge(
                pol["scanner"].get("artifact_shield", {}), sc["artifact_shield"]
            )

    ic = settings.get("intel", {})
    if "fast_path_threshold" in ic and not mode_overridden:
        pol["intel"]["fast_path_threshold"] = float(ic["fast_path_threshold"])

    if honor_env:
        apply_env_overrides(pol)

    return pol


def compute_effective_routes(settings: dict[str, Any]) -> dict[str, str]:
    """Build the Gateway `DEFAULT_ROUTES` map from default upstream + custom model_routes."""
    gw = settings.get("gateway", {})
    routes: dict[str, str] = {
        "default": str(gw.get("default_upstream") or OLLAMA_URL).rstrip("/"),
    }
    for k, v in (gw.get("model_routes") or {}).items():
        if isinstance(k, str) and isinstance(v, str) and _is_valid_http_url(v):
            routes[k] = v.rstrip("/")
    return routes


def apply_settings_to_runtime(settings: dict[str, Any], *, honor_env: bool = True) -> dict[str, Any]:
    """Hot-reload Gateway, Threat Intel, and Content Scanner in-memory from settings."""
    pol = build_policy_from_settings(settings, honor_env=honor_env)
    routes = compute_effective_routes(settings)

    try:
        from gatenx import gateway

        gateway.set_policy(pol)
        gateway.set_routes(routes)
    except Exception:
        pass

    try:
        from gatenx import intel

        intel.set_policy(pol)
        ic = settings.get("intel", {})
        intel.configure_ollama(
            ollama_url=ic.get("ollama_url"),
            d3_model=ic.get("d3_model"),
        )
    except Exception:
        pass

    try:
        from gatenx import scanner

        scanner.set_policy(pol)
        sc = settings.get("scanner", {})
        if honor_env and "SCANNER_ALLOW_PRIVATE" in os.environ:
            scanner.ALLOW_PRIVATE = os.environ["SCANNER_ALLOW_PRIVATE"].strip().lower() in ("1", "true", "yes")
        elif "allow_private" in sc:
            scanner.ALLOW_PRIVATE = bool(sc["allow_private"])
    except Exception:
        pass

    return pol
