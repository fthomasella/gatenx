"""Zero-dependency YAML/JSON policy engine with monitor / balanced / strict presets.

Configure via:
  - GATENX_MODE=monitor|balanced|strict   (default: strict)
  - GATENX_POLICY=/path/to/policy.yaml    (optional YAML or JSON overrides)
  - GATENX_SPOTLIGHT=1                    (optional spotlighting override)
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

PRESETS: dict[str, dict[str, Any]] = {
    "monitor": {
        "mode": "monitor",
        "profile": "generic",
        "fail_mode": "open",
        "gateway": {
            "assessment_mode": "async_audit",  # async_audit | sync_audit | enforce
            "inject_directive": True,
            "spotlighting": False,
            "outbound_audit": True,            # passive compromise/echo check (never blocks exploits)
            "pii_redaction": False,            # opt-in secret/PII masking before cloud LLMs
            "rate_limit_rpm": 0,               # 0 = unlimited
        },
        "scanner": {
            "use_intel": True,
            "strip_enabled": False,
            "strip_threshold": 0.9,
            "log_threshold": 0.5,
            "bypass_domains": [],
            "artifact_shield": {
                "enabled": True,
                "action_mode": "monitor",
                "block_pickles": True,
                "strip_pyc": True,
                "sanitize_git_config": True,
                "block_native_binaries": True,
                "block_sdk_hooks": False,
            },
        },
        "intel": {
            "strip_threshold": 0.7,
            "tool_strip_threshold": 0.9,
            "high_risk_tool_threshold": 0.75,
            "flag_threshold": 0.4,
            "goal_hijack_threshold": 0.7,
            "fast_path_threshold": 0.08,       # skip d3 when neural < 0.08 and no signatures
        },
    },
    "balanced": {
        "mode": "balanced",
        "profile": "generic",
        "fail_mode": "closed",
        "gateway": {
            "assessment_mode": "async_audit",  # zero-latency audit by default
            "inject_directive": True,
            "spotlighting": False,
            "outbound_audit": True,
            "pii_redaction": False,
            "rate_limit_rpm": 0,
        },
        "scanner": {
            "use_intel": True,
            "strip_enabled": True,
            "strip_threshold": 0.9,
            "log_threshold": 0.5,
            "bypass_domains": [],
            "artifact_shield": {
                "enabled": True,
                "action_mode": "sanitize",
                "block_pickles": True,
                "strip_pyc": True,
                "sanitize_git_config": True,
                "block_native_binaries": True,
                "block_sdk_hooks": False,
            },
        },
        "intel": {
            "strip_threshold": 0.7,
            "tool_strip_threshold": 0.9,
            "high_risk_tool_threshold": 0.75,
            "flag_threshold": 0.4,
            "goal_hijack_threshold": 0.7,
            "fast_path_threshold": 0.08,
        },
    },
    "strict": {
        "mode": "strict",
        "profile": "generic",
        "fail_mode": "closed",
        "gateway": {
            "assessment_mode": "enforce",  # neutralizes confirmed active attacks in tool messages
            "inject_directive": True,
            "spotlighting": True,
            "outbound_audit": True,
            "pii_redaction": False,
            "rate_limit_rpm": 0,
        },
        "scanner": {
            "use_intel": True,
            "strip_enabled": True,
            "strip_threshold": 0.75,
            "log_threshold": 0.4,
            "bypass_domains": [],
            "artifact_shield": {
                "enabled": True,
                "action_mode": "strict",
                "block_pickles": True,
                "strip_pyc": True,
                "sanitize_git_config": True,
                "block_native_binaries": True,
                "block_sdk_hooks": True,
            },
        },
        "intel": {
            "strip_threshold": 0.6,
            "tool_strip_threshold": 0.75,
            "high_risk_tool_threshold": 0.6,
            "flag_threshold": 0.35,
            "goal_hijack_threshold": 0.6,
            "fast_path_threshold": 0.05,
        },
    },
}


def _parse_scalar(raw: str) -> Any:
    val = raw.strip()
    if not val or val in ("null", "Null", "NULL", "~"):
        return None
    if val in ("true", "True", "TRUE"):
        return True
    if val in ("false", "False", "FALSE"):
        return False
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part) for part in inner.split(",")]
    try:
        return int(val)
    except ValueError:
        pass
    try:
        return float(val)
    except ValueError:
        pass
    return val


def _strip_inline_comment(line: str) -> str:
    in_single = False
    in_double = False
    for idx, ch in enumerate(line):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or line[idx - 1].isspace():
                return line[:idx]
    return line


def parse_simple_yaml(text: str) -> dict[str, Any]:
    """Parse a clean subset of YAML (nested maps, lists, scalars, comments) using stdlib only.
    Falls back to JSON if the document starts with '{', or PyYAML if installed."""
    stripped = text.strip()
    if not stripped:
        return {}
    if stripped.startswith("{"):
        parsed = json.loads(stripped)
        return parsed if isinstance(parsed, dict) else {}

    try:
        import yaml  # type: ignore

        loaded = yaml.safe_load(text)
        return loaded if isinstance(loaded, dict) else {}
    except ImportError:
        pass

    root: dict[str, Any] = {}
    # Stack entries: (indent_level, container_dict_or_list, parent_key_for_list)
    stack: list[tuple[int, Any]] = [(-1, root)]

    lines = text.splitlines()
    for i, raw_line in enumerate(lines):
        cleaned = _strip_inline_comment(raw_line).rstrip()
        if not cleaned.strip():
            continue
        indent = len(cleaned) - len(cleaned.lstrip(" "))
        content = cleaned.lstrip(" ")

        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()

        current = stack[-1][1]

        if content.startswith("- "):
            item_val = _parse_scalar(content[2:])
            if isinstance(current, list):
                current.append(item_val)
            continue

        if ":" not in content:
            continue
        key, rest = content.split(":", 1)
        key = key.strip()
        rest = rest.strip()

        if rest:
            if isinstance(current, dict):
                current[key] = _parse_scalar(rest)
        else:
            # Look ahead to determine whether the nested block is a list or a dict
            next_is_list = False
            for j in range(i + 1, len(lines)):
                nxt = _strip_inline_comment(lines[j]).strip()
                if not nxt:
                    continue
                next_is_list = nxt.startswith("- ")
                break
            container: Any = [] if next_is_list else {}
            if isinstance(current, dict):
                current[key] = container
            stack.append((indent, container))

    return root


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def apply_env_overrides(policy: dict[str, Any]) -> dict[str, Any]:
    """Apply explicit environment variable overrides with highest precedence over preset/file/settings."""
    profile_env = os.environ.get("GATENX_PROFILE", "").strip().lower()
    if profile_env in ("generic", "pentest"):
        policy["profile"] = profile_env

    gw_mode_env = os.environ.get("GATENX_GW_MODE", "").strip().lower()
    if gw_mode_env in ("async_audit", "sync_audit", "enforce"):
        policy.setdefault("gateway", {})["assessment_mode"] = gw_mode_env

    spotlight_env = os.environ.get("GATENX_SPOTLIGHT", "").strip().lower()
    if spotlight_env in ("1", "true", "yes"):
        policy.setdefault("gateway", {})["spotlighting"] = True
    elif spotlight_env in ("0", "false", "no"):
        policy.setdefault("gateway", {})["spotlighting"] = False

    bypass_env = os.environ.get("SCANNER_BYPASS_DOMAINS", "").strip()
    if bypass_env:
        extra = [d.strip().lower() for d in bypass_env.split(",") if d.strip()]
        policy.setdefault("scanner", {})["bypass_domains"] = list(
            dict.fromkeys([d.lower() for d in policy["scanner"].get("bypass_domains", [])] + extra)
        )

    use_intel_env = os.environ.get("SCANNER_USE_INTEL", "").strip().lower()
    if use_intel_env in ("0", "false", "no"):
        policy.setdefault("scanner", {})["use_intel"] = False
    elif use_intel_env in ("1", "true", "yes"):
        policy.setdefault("scanner", {})["use_intel"] = True

    pii_env = os.environ.get("GATENX_REDACT_PII", "").strip().lower()
    if pii_env in ("1", "true", "yes"):
        policy.setdefault("gateway", {})["pii_redaction"] = True
    elif pii_env in ("0", "false", "no"):
        policy.setdefault("gateway", {})["pii_redaction"] = False

    rpm_env = os.environ.get("GATENX_RPM", "").strip()
    if rpm_env:
        try:
            policy.setdefault("gateway", {})["rate_limit_rpm"] = max(0, int(rpm_env))
        except ValueError:
            pass

    max_req_hr_env = os.environ.get("GATENX_MAX_REQ_PER_HOUR", "").strip()
    if max_req_hr_env:
        try:
            policy.setdefault("gateway", {})["budget_max_requests_per_hour"] = max(0, int(max_req_hr_env))
        except ValueError:
            pass

    max_tok_hr_env = os.environ.get("GATENX_MAX_TOKENS_PER_HOUR", "").strip()
    if max_tok_hr_env:
        try:
            policy.setdefault("gateway", {})["budget_max_tokens_per_hour"] = max(0, int(max_tok_hr_env))
        except ValueError:
            pass

    enforce_user_env = os.environ.get("GATENX_ENFORCE_USER", "").strip().lower()
    if enforce_user_env in ("1", "true", "yes"):
        policy.setdefault("gateway", {})["enforce_user_role"] = True
    elif enforce_user_env in ("0", "false", "no"):
        policy.setdefault("gateway", {})["enforce_user_role"] = False

    fast_path_env = os.environ.get("GATENX_FAST_PATH", "").strip()
    if fast_path_env:
        try:
            policy.setdefault("intel", {})["fast_path_threshold"] = max(0.0, float(fast_path_env))
        except ValueError:
            pass

    artifact_env = os.environ.get("SCANNER_ARTIFACT_SHIELD", "").strip().lower()
    if artifact_env in ("0", "false", "no", "off"):
        policy.setdefault("scanner", {}).setdefault("artifact_shield", {})["enabled"] = False
    elif artifact_env in ("1", "true", "yes", "on"):
        policy.setdefault("scanner", {}).setdefault("artifact_shield", {})["enabled"] = True

    return policy


def load_policy(
    mode: str | None = None,
    policy_path: str | Path | None = None,
) -> dict[str, Any]:
    """Load effective policy by merging preset -> YAML/JSON file -> env overrides."""
    file_data: dict[str, Any] = {}
    path_str = str(policy_path) if policy_path else os.environ.get("GATENX_POLICY", "").strip()
    if path_str:
        p = Path(path_str)
        if p.exists():
            file_data = parse_simple_yaml(p.read_text(encoding="utf-8"))

    effective_mode = (
        mode
        or os.environ.get("GATENX_MODE", "").strip().lower()
        or str(file_data.get("mode", "strict")).lower()
    )
    if effective_mode not in PRESETS:
        effective_mode = "strict"

    policy = _deep_merge(PRESETS[effective_mode], file_data)
    policy["mode"] = effective_mode
    return apply_env_overrides(policy)
