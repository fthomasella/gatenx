#!/usr/bin/env python3
"""GateNx Static Security Linter, Architectural Invariant Checker & Empirical ReDoS Fuzzer.

Zero-dependency (Python 3.10+ stdlib-only) automated gate designed to catch the exact
classes of security bugs that slip into new code before they ever reach a commit:

  1. Zero-dependency core AST import check (all gatenx/*.py stay stdlib-only).
  2. Forbidden unsafe API & anti-pattern AST check (eval/exec/pickle/shell=True,
     raw hmac.compare_digest outside safe_compare_secret, unbounded `for line in f:`
     on log readers, static adjacent-quantifier regex bugs).
  3. Empirical ReDoS fuzzer over EVERY compiled `re.Pattern` in ALL `gatenx.*` modules.
  4. Threat-model & detection registry consistency (THREAT_SIGS == SEVERITY_MAP,
     measure._ACTIVE_ATTACK_SIGS == intel._ACTIVE_ATTACK_SIGS, every gatenx/*.py in THREAT-MODEL.md).
  5. Dogfooding check: GateNx's own AGENTS.md, Makefile, requirements.txt, and
     .github/workflows/ci.yml must pass Artifact Shield in strict mode.
  6. Repo hygiene check: .gitignore excludes security/ and images/security/, and
     no private files under those paths are tracked in git.

Run directly:
    python tests/security_lint.py
"""
from __future__ import annotations

import ast
import importlib
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
GATENX_DIR = ROOT / "gatenx"
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Ensure importing gatenx modules never pollutes workspace logs/
if not os.environ.get("GATENX_LOG_DIR"):
    os.environ["GATENX_LOG_DIR"] = tempfile.mkdtemp(prefix="gatenx-sec-lint-")

OPTIONAL_ML_MODULES = frozenset({
    "torch",
    "transformers",
    "onnxruntime",
    "optimum",
    "numpy",
    "huggingface_hub",
})

# Explicitly documented optional stdlib-fallback imports (must be lazy inside a function)
OPTIONAL_FALLBACK_IMPORTS: dict[str, frozenset[str]] = {
    "policy.py": frozenset({"yaml"}),
    "scanner.py": frozenset({"certifi"}),
}

# Modules that read untrusted/large JSONL log files where `for line in f:` is forbidden
BOUNDED_LOG_READER_MODULES = frozenset({
    "measure.py",
    "status.py",
    "dashboard.py",
})

# Empirical ReDoS probes: linear O(n) regexes finish in <2ms; backtracking regexes blow up >200ms
REDOS_PROBES: list[tuple[str, str]] = [
    ("spaces_25k", " " * 25_000 + "!"),
    ("tabs_25k", "\t" * 25_000 + "!"),
    ("alpha_25k", "a" * 25_000 + "!"),
    ("curl_gt_2500", "curl>" * 2_500 + "!"),
    ("curl_o_spaces", "curl -o" + " " * 25_000 + "!"),
    ("html_comment_10k", "<!--" * 10_000),
    ("hash_line_25k", "# " + "a" * 25_000 + "\n"),
    ("kv_pairs_12k", "a=" * 12_000 + "!"),
    ("pip_args_10k", "pip install " + "pkg " * 10_000 + "!"),
    ("fsmonitor_spaces", "fsmonitor" + " " * 20_000 + "x"),
    ("action_req_10k", "Action Required: " + "a " * 10_000 + "!"),
    ("make_shell_15k", "$(shell " + " " * 15_000 + "x"),
    ("eval_subshell_15k", "eval $(" + " " * 15_000 + "x"),
    ("cmake_exec_15k", "execute_process(" + " " * 15_000 + "x"),
    ("pem_headers_3k", "-----BEGIN PRIVATE KEY-----\n" * 3_000),
    ("ignore_prev_4k", "ignore previous " * 4_000 + "!"),
    ("system_tag_20k", "[system]: " + "a" * 20_000 + "!"),
    ("backslash_nl_15k", "\\\n" * 15_000 + "!"),
    ("url_dots_8k", "http://a." + "b." * 8_000 + "!"),
    ("yaml_colons_10k", "a: " * 10_000 + "!"),
    ("json_braces_10k", '{"a":' * 5_000 + "1"),
    ("env_export_15k", "export FOO=" + " " * 15_000 + "curl"),
]

# Generous ceiling for shared CI runners (linear regexes take <3ms; real ReDoS takes >500ms-15s)
REDOS_FAIL_MS = 150.0
REDOS_WARN_MS = 50.0

# Static regex anti-patterns that almost always indicate catastrophic backtracking
_STATIC_REGEX_SMELLS: list[tuple[str, re.Pattern[str]]] = [
    ("adjacent whitespace quantifiers ([ \\t]+[ \\t]* or \\s+\\s*)", re.compile(r"(?:\[ \\t\]|\\s)[+*](?:\[ \\t\]|\\s)[+*]")),
    ("nested unbounded quantifier ((.+)+ / (.*)+ / (\\S+)+ / ([^\\n]+)+)", re.compile(r"\((?:\.\+|\.\*|\\S\+|\[[^\]]+\]\+)\)[+*]")),
]


def _root_module_name(name: str) -> str:
    return name.split(".", 1)[0]


def check_zero_deps_ast() -> list[str]:
    """Check 1: All gatenx/*.py imports must be stdlib or gatenx (ML lazy-only in classifier.py)."""
    errors: list[str] = []
    # Include tomllib (stdlib since Python 3.11, guarded with ImportError fallback on 3.10)
    stdlib = sys.stdlib_module_names | {"__future__", "gatenx", "tomllib"}

    for py_file in sorted(GATENX_DIR.glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
        is_classifier = py_file.name == "classifier.py"
        allowed_lazy = (OPTIONAL_ML_MODULES if is_classifier else frozenset()) | OPTIONAL_FALLBACK_IMPORTS.get(py_file.name, frozenset())

        # Walk with scope tracking to distinguish top-level vs lazy function-level imports
        def _visit(node: ast.AST, in_func: bool) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for child in ast.iter_child_nodes(node):
                    _visit(child, True)
                return
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = _root_module_name(alias.name)
                    if top not in stdlib:
                        if in_func and top in allowed_lazy:
                            continue
                        errors.append(
                            f"[zero-deps] {py_file.name}:{node.lineno} imports non-stdlib module {alias.name!r}"
                            + (" (must be lazy inside function)" if top in allowed_lazy else "")
                        )
            elif isinstance(node, ast.ImportFrom):
                if node.level and node.level > 0:
                    return  # relative import within gatenx package
                if node.module:
                    top = _root_module_name(node.module)
                    if top not in stdlib:
                        if in_func and top in allowed_lazy:
                            return
                        errors.append(
                            f"[zero-deps] {py_file.name}:{node.lineno} imports from non-stdlib module {node.module!r}"
                            + (" (must be lazy inside function)" if top in allowed_lazy else "")
                        )
            for child in ast.iter_child_nodes(node):
                _visit(child, in_func)

        _visit(tree, False)

    return errors


def _call_dotted_name(func: ast.expr) -> str:
    parts: list[str] = []
    cur: ast.AST = func
    while isinstance(cur, ast.Attribute):
        parts.append(cur.attr)
        cur = cur.value
    if isinstance(cur, ast.Name):
        parts.append(cur.id)
        return ".".join(reversed(parts))
    return ""


def check_unsafe_apis_ast() -> list[str]:
    """Check 2: Ban dangerous APIs, raw hmac.compare_digest, and unbounded log line iteration."""
    errors: list[str] = []

    banned_calls = {
        "eval",
        "exec",
        "pickle.load",
        "pickle.loads",
        "marshal.loads",
        "shelve.open",
        "os.system",
        "os.popen",
    }

    for py_file in sorted(GATENX_DIR.glob("*.py")):
        src = py_file.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(py_file))

        # Track enclosing function for allowlisted config.py:safe_compare_secret
        def _visit(node: ast.AST, func_name: str | None) -> None:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for child in ast.iter_child_nodes(node):
                    _visit(child, node.name)
                return

            if isinstance(node, ast.Call):
                dotted = _call_dotted_name(node.func)
                if dotted in banned_calls:
                    errors.append(f"[unsafe-api] {py_file.name}:{node.lineno} calls forbidden {dotted}()")
                if dotted == "yaml.load":
                    loader_kw = [kw for kw in node.keywords if kw.arg == "Loader"]
                    if not loader_kw:
                        errors.append(f"[unsafe-api] {py_file.name}:{node.lineno} calls yaml.load() without SafeLoader")
                if dotted.startswith("subprocess.") or dotted in {"Popen", "run", "call", "check_call", "check_output"}:
                    for kw in node.keywords:
                        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                            errors.append(f"[unsafe-api] {py_file.name}:{node.lineno} calls {dotted}(..., shell=True)")
                if dotted == "hmac.compare_digest":
                    if not (py_file.name == "config.py" and func_name == "safe_compare_secret"):
                        errors.append(
                            f"[auth-hygiene] {py_file.name}:{node.lineno} uses raw hmac.compare_digest(); "
                            "use gatenx.config.safe_compare_secret() instead"
                        )
                if dotted == "re.compile" and node.args and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str):
                    pat_str = node.args[0].value
                    for label, smell_rx in _STATIC_REGEX_SMELLS:
                        if smell_rx.search(pat_str):
                            errors.append(
                                f"[regex-smell] {py_file.name}:{node.lineno} triggers {label}: {pat_str[:80]!r}"
                            )

            # Check unbounded `for line in f:` inside log reader modules
            if py_file.name in BOUNDED_LOG_READER_MODULES and isinstance(node, ast.With):
                opened_vars: set[str] = set()
                for item in node.items:
                    ctx = item.context_expr
                    if isinstance(ctx, ast.Call):
                        ctx_name = _call_dotted_name(ctx.func)
                        if ctx_name == "open" or ctx_name.endswith(".open"):
                            if isinstance(item.optional_vars, ast.Name):
                                opened_vars.add(item.optional_vars.id)
                if opened_vars:
                    for sub in ast.walk(node):
                        if isinstance(sub, ast.For) and isinstance(sub.iter, ast.Name) and sub.iter.id in opened_vars:
                            errors.append(
                                f"[bounded-io] {py_file.name}:{sub.lineno} iterates unbounded `for ... in {sub.iter.id}:`; "
                                "use bounded readline(_MAX_LINE_BYTES + 1) instead"
                            )

            for child in ast.iter_child_nodes(node):
                _visit(child, func_name)

        _visit(tree, None)

    return errors


def _collect_patterns(obj: object, prefix: str, seen_ids: set[int], out: dict[tuple[str, int], tuple[str, re.Pattern[str]]]) -> None:
    obj_id = id(obj)
    if obj_id in seen_ids:
        return
    if isinstance(obj, re.Pattern):
        seen_ids.add(obj_id)
        if isinstance(obj.pattern, str):
            key = (obj.pattern, obj.flags)
            if key not in out:
                out[key] = (prefix, obj)
        return
    if isinstance(obj, (list, tuple, set, frozenset)):
        seen_ids.add(obj_id)
        for idx, item in enumerate(obj):
            _collect_patterns(item, f"{prefix}[{idx}]", seen_ids, out)
    elif isinstance(obj, dict):
        seen_ids.add(obj_id)
        for k, v in obj.items():
            _collect_patterns(v, f"{prefix}[{k!r}]", seen_ids, out)
    elif isinstance(obj, type) and getattr(obj, "__module__", "").startswith("gatenx."):
        seen_ids.add(obj_id)
        for attr, val in vars(obj).items():
            if not attr.startswith("__"):
                _collect_patterns(val, f"{prefix}.{attr}", seen_ids, out)


def check_redos_fuzz() -> tuple[list[str], list[str], int, tuple[float, str, str]]:
    """Check 3: Empirically fuzz EVERY compiled re.Pattern across all gatenx.* modules."""
    errors: list[str] = []
    warnings: list[str] = []
    patterns: dict[tuple[str, int], tuple[str, re.Pattern[str]]] = {}
    seen_ids: set[int] = set()

    for py_file in sorted(GATENX_DIR.glob("*.py")):
        if py_file.name == "__init__.py" or py_file.name == "__main__.py":
            continue
        mod_name = f"gatenx.{py_file.stem}"
        mod = importlib.import_module(mod_name)
        for attr, val in vars(mod).items():
            if attr.startswith("__"):
                continue
            _collect_patterns(val, f"{mod_name}.{attr}", seen_ids, patterns)

    slowest = (0.0, "", "")
    for (_pat_str, _flags), (origin, rx) in patterns.items():
        for probe_name, probe_text in REDOS_PROBES:
            t0 = time.perf_counter()
            rx.search(probe_text)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            if elapsed_ms > slowest[0]:
                slowest = (elapsed_ms, origin, probe_name)
            if elapsed_ms > REDOS_FAIL_MS:
                errors.append(
                    f"[redos] {origin} took {elapsed_ms:.1f} ms on probe {probe_name!r} "
                    f"(limit {REDOS_FAIL_MS:.0f} ms) — pattern: {rx.pattern[:90]!r}"
                )
            elif elapsed_ms > REDOS_WARN_MS:
                warnings.append(
                    f"[redos-warn] {origin} took {elapsed_ms:.1f} ms on probe {probe_name!r}"
                )

    return errors, warnings, len(patterns), slowest


def check_registry_and_threat_model() -> list[str]:
    """Check 4: Threat-model and signature registry consistency."""
    errors: list[str] = []
    import gatenx.intel as intel
    import gatenx.measure as measure

    missing_sev = sorted(set(intel.THREAT_SIGS.keys()) - set(intel.SEVERITY_MAP.keys()))
    if missing_sev:
        errors.append(f"[registry] intel.THREAT_SIGS missing from intel.SEVERITY_MAP: {missing_sev}")

    if measure._ACTIVE_ATTACK_SIGS != intel._ACTIVE_ATTACK_SIGS:
        errors.append(
            f"[registry] measure._ACTIVE_ATTACK_SIGS ({sorted(measure._ACTIVE_ATTACK_SIGS)}) "
            f"!= intel._ACTIVE_ATTACK_SIGS ({sorted(intel._ACTIVE_ATTACK_SIGS)})"
        )

    tm_path = ROOT / "THREAT-MODEL.md"
    if not tm_path.exists():
        errors.append("[threat-model] THREAT-MODEL.md is missing")
    else:
        tm_text = tm_path.read_text(encoding="utf-8")
        for py_file in sorted(GATENX_DIR.glob("*.py")):
            if py_file.name == "__init__.py":
                continue
            if py_file.name not in tm_text:
                errors.append(f"[threat-model] gatenx/{py_file.name} is not documented in THREAT-MODEL.md")

    return errors


def check_dogfooding() -> list[str]:
    """Check 5: GateNx's own repo files must pass Artifact Shield in strict mode."""
    errors: list[str] = []
    import gatenx.artifact_scanner as artifact_scanner

    dogfood_files = [
        ("AGENTS.md", "text/markdown"),
        ("Makefile", "text/plain"),
        ("requirements.txt", "text/plain"),
        (".github/workflows/ci.yml", "text/yaml"),
    ]
    for rel_path, content_type in dogfood_files:
        fp = ROOT / rel_path
        if not fp.exists():
            continue
        res = artifact_scanner.scan_artifact(
            url=f"https://github.com/fthomasella/gatenx/raw/master/{rel_path}",
            content_type=content_type,
            headers=[],
            body=fp.read_bytes(),
            policy={"mode": "strict"},
        )
        if res.get("action") != "pass":
            descs = [
                f"{f.get('category')}/{f.get('severity')}: {f.get('description')}"
                for f in res.get("findings", [])
            ]
            errors.append(
                f"[dogfood] {rel_path} triggered Artifact Shield strict mode (action={res.get('action')}): {descs}"
            )

    return errors


def check_repo_hygiene() -> list[str]:
    """Check 6: Ensure private security/ folders are ignored and never tracked in git."""
    errors: list[str] = []
    gitignore_path = ROOT / ".gitignore"
    if not gitignore_path.exists():
        errors.append("[hygiene] .gitignore is missing")
    else:
        gi_lines = {line.strip() for line in gitignore_path.read_text(encoding="utf-8").splitlines()}
        for required in ("security/", "images/security/"):
            if required not in gi_lines:
                errors.append(f"[hygiene] .gitignore must exclude {required!r}")

    if (ROOT / ".git").exists():
        proc = subprocess.run(
            ["git", "ls-files", "security/", "images/security/"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        tracked = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        if tracked:
            errors.append(f"[hygiene] Private files tracked in git: {tracked}")

    return errors


def main() -> int:
    all_errors: list[str] = []
    all_warnings: list[str] = []

    print("=" * 68)
    print("  GateNx Static Security Linter & Empirical ReDoS Fuzzer")
    print("=" * 68)

    c1 = check_zero_deps_ast()
    print(f"  [1/6] Zero-deps core AST check ............ {'PASS' if not c1 else f'FAIL ({len(c1)})'}")
    all_errors.extend(c1)

    c2 = check_unsafe_apis_ast()
    print(f"  [2/6] Unsafe APIs & bounded I/O AST ....... {'PASS' if not c2 else f'FAIL ({len(c2)})'}")
    all_errors.extend(c2)

    c3, w3, n_pats, slowest = check_redos_fuzz()
    print(
        f"  [3/6] Empirical ReDoS fuzzer ({n_pats} regexes, {len(REDOS_PROBES)} probes) ... "
        f"{'PASS' if not c3 else f'FAIL ({len(c3)})'} "
        f"(max {slowest[0]:.2f}ms: {slowest[1]} on {slowest[2]})"
    )
    all_errors.extend(c3)
    all_warnings.extend(w3)

    c4 = check_registry_and_threat_model()
    print(f"  [4/6] Registry & THREAT-MODEL sync ........ {'PASS' if not c4 else f'FAIL ({len(c4)})'}")
    all_errors.extend(c4)

    c5 = check_dogfooding()
    print(f"  [5/6] Repo dogfooding (Artifact Shield) ... {'PASS' if not c5 else f'FAIL ({len(c5)})'}")
    all_errors.extend(c5)

    c6 = check_repo_hygiene()
    print(f"  [6/6] Repo hygiene (.gitignore / git) ..... {'PASS' if not c6 else f'FAIL ({len(c6)})'}")
    all_errors.extend(c6)

    if all_warnings:
        print("\nWarnings:")
        for w in all_warnings:
            print(f"  WARN: {w}")

    if all_errors:
        print(f"\nFAILED with {len(all_errors)} security lint violation(s):")
        for e in all_errors:
            print(f"  ERR:  {e}")
        return 1

    print("\nALL 6 SECURITY LINT GATES PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
