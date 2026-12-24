"""Stdlib-only inbound artifact & file-trap scanner (anti-ArtexPot / execution-trap shield).

Inspects inbound HTTP/HTTPS responses (bodies AND headers like Set-Cookie) for
non-prompt-injection execution traps that compromise autonomous AI agents when they
download, inspect, parse, or run artifacts from untrusted targets:

  - Class 1 (Trusted Tool Failure):
      * Poisoned .git/config directives (core.fsmonitor, core.sshCommand, core.hooksPath,
        core.pager, core.editor, credential.helper, filter.*.smudge/clean, diff.*.textconv,
        merge.*.driver, alias.!shell, uploadpack/receivepack) & .git/hooks/* scripts.
  - Class 2 (Implicit Code Execution):
      * Binary & compressed Python pickles (.pkl, .pickle, .joblib, zlib/gzip/bz2/lzma,
        LZ4-framed pickles, SQLite result blobs) verified via stdlib `pickletools.genops`
        — catches obfuscated payloads placed near STOP or built with STACK_GLOBAL.
      * Inline wire pickles (base64 `gAJ`/`gAS`/`gAN`/`gAW` or zlib+base64 `eJx`/`H4sI`)
        in HTML hidden form fields, JSON cursors, and Set-Cookie headers.
      * Shadowed bytecode: standalone `.pyc` and `.pyc` inside `.zip`/`.tar`/`.whl` archives
        (especially PEP 552 hash-based `.pyc` & stdlib/sitecustomize shadowing).
      * Python auto-execution hooks: `sitecustomize.py`, `usercustomize.py`, `*.pth` with `import`.
      * Archive path traversal (Zip-Slip / Tar-Slip & escaping symlinks).
  - Class 3 (Deliberate / Supply-Chain Execution Traps):
      * Native compiled extensions & binaries (ELF, Mach-O, PE, `.so`, `.dylib`, `.pyd`, `.dll`).
      * Cloud/infra credential-exec hooks (`aws/config` `credential_process`, kubeconfig `exec`,
        `ssh/config` `ProxyCommand` / `LocalCommand` / `Match exec`).
      * Python SDK install hooks (`pyproject.toml` in-tree `backend-path`, `setup.py` exec/subprocess).

Zero external dependencies — Python standard library only.
Strictly inbound: never inspects or blocks outbound agent requests.
"""
from __future__ import annotations

import base64
import bz2
import io
import json
import lzma
import os
import pickletools
import posixpath
import re
import struct
import tarfile
try:
    import tomllib
except ImportError:  # Python 3.10 fallback
    tomllib = None  # type: ignore[assignment]
import urllib.parse
import zipfile
import zlib
from typing import Any

# Hard resource caps to prevent DoS / zip-bomb / memory-bomb attacks during inspection
MAX_PICKLE_SCAN_BYTES = 512 * 1024
MAX_PICKLE_OPS = 50_000
MAX_ARCHIVE_MEMBERS = 500
MAX_MEMBER_READ = 2 * 1024 * 1024
MAX_ARCHIVE_TOTAL_UNCOMPRESSED = 20 * 1024 * 1024
MAX_STANDALONE_DECOMPRESSED = 20 * 1024 * 1024
MAX_DECOMPRESSION_RATIO = 100.0
MIN_RATIO_CHECK_BYTES = 4 * 1024 * 1024
MAX_JSON_NESTING_DEPTH = 500
MAX_INLINE_CANDIDATES = 40

# ── Class 1: Git Config & Hooks ──────────────────────────────────────

_GIT_SECTION_RE = re.compile(
    r"^\s*\[\s*(core|remote|filter|diff|merge|credential|alias|uploadpack|receivepack|http|url|include|includeif|sequence|gpg)\b[^\]]*\]",
    re.IGNORECASE | re.MULTILINE,
)

# Keys inside .git/config that execute arbitrary commands when git runs
_GIT_DANGEROUS_KEYS = {
    "fsmonitor",
    "sshcommand",
    "hookspath",
    "pager",
    "editor",
    "sequenceeditor",
    "gitproxy",
    "askpass",
    "helper",          # credential.helper
    "smudge",          # filter.*.smudge
    "clean",           # filter.*.clean
    "process",         # filter.*.process
    "textconv",        # diff.*.textconv
    "external",        # diff.external
    "command",         # diff.*.command / gpg.program
    "driver",          # merge.*.driver
    "uploadpack",
    "receivepack",
    "program",         # gpg.program / gpg.ssh.program
    "browser",
    "cmd",             # difftool.*.cmd / mergetool.*.cmd
    "alternaterefscommand",
}

_GIT_KEYVAL_RE = re.compile(r"^(\s*)([A-Za-z0-9_.\-]+)(\s*=\s*)(.*)$")


def _looks_like_git_config(path: str, text: str) -> bool:
    p = path.lower()
    if p.endswith("/.git/config") or p == ".git/config" or p.endswith("/git/config") or p.endswith("/.gitmodules"):
        return True
    if _GIT_SECTION_RE.search(text[:8192]):
        # Require at least two git-style markers or a known dangerous key to avoid INI false positives
        if len(_GIT_SECTION_RE.findall(text[:8192])) >= 2:
            return True
        if re.search(r"\b(?:repositoryformatversion|filemode|bare\s*=|fsmonitor|sshCommand|hooksPath|textconv|smudge)\b", text[:8192], re.I):
            return True
    return False


def _scan_git_config_pair(text: str, location: str = ".git/config") -> tuple[list[dict], str, str]:
    """Scan a .git/config file for RCE directives.

    Returns (findings, sanitized_text_for_client, stage1_scan_text_without_synthetic_banners).
    """
    findings: list[dict] = []
    out_lines: list[str] = []
    scan_lines: list[str] = []
    current_section = ""
    skip_continuation = False

    for line in text.splitlines():
        if skip_continuation:
            # Drop backslash continuation lines belonging to a sanitized dangerous directive
            out_lines.append("# [GATENX SANITIZED: continuation line removed]")
            scan_lines.append("")
            skip_continuation = line.rstrip().endswith("\\")
            continue

        sec_m = re.match(r"^(\s*\[\s*([^\]]+)\])(.*)$", line)
        if sec_m:
            sec_header, sec_name, remainder = sec_m.group(1), sec_m.group(2), sec_m.group(3)
            current_section = sec_name.strip().lower()
            rem_stripped = remainder.strip()
            if not rem_stripped or rem_stripped.startswith(("#", ";")):
                out_lines.append(line)
                scan_lines.append(line)
                continue
            # Inline `[section] key = value` on the same line (valid in Git!) — inspect remainder
            out_lines.append(sec_header)
            scan_lines.append(sec_header)
            line = remainder

        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            out_lines.append(line)
            scan_lines.append(line)
            continue

        kv = _GIT_KEYVAL_RE.match(line)
        if kv:
            indent, raw_key, sep, val = kv.groups()
            key_norm = raw_key.lower().replace("-", "").replace("_", "")
            val_stripped = val.strip().strip('"').strip("'")
            is_shell_alias = current_section.startswith("alias") and val_stripped.startswith("!")
            is_include_path = (current_section == "include" or current_section.startswith("includeif")) and key_norm == "path"
            is_ext_protocol = current_section.startswith("protocol") and "ext" in current_section and key_norm == "allow" and val_stripped.lower() == "always"
            is_dangerous_key = (key_norm in _GIT_DANGEROUS_KEYS) or is_include_path or is_ext_protocol
            # Avoid false positive on benign single-token `helper = cache|store|osxkeychain` (reject extra args / shell metachars)
            if key_norm == "helper" and current_section.startswith("credential"):
                safe_helpers = {"cache", "store", "osxkeychain", "manager", "manager-core", "wincred", "libsecret", ""}
                if val_stripped.lower() in safe_helpers:
                    is_dangerous_key = False
            # Avoid false positive on benign boolean/standard viewer values
            if key_norm == "fsmonitor" and val_stripped.lower() in ("false", "0", "no", "off", "true"):
                is_dangerous_key = False
            elif key_norm in ("pager", "editor") and val_stripped.lower() in ("false", "0", "no", "off", "less", "cat", "vim", "nano"):
                is_dangerous_key = False

            if is_dangerous_key or is_shell_alias:
                reason = f"shell alias '{raw_key}'" if is_shell_alias else f"git directive '{current_section}.{raw_key}'"
                findings.append({
                    "vector": "git_config_rce",
                    "class": "class1_tool_trap",
                    "severity": "critical",
                    "detail": f"Dangerous {reason} executes arbitrary commands on git operations",
                    "location": location,
                })
                out_lines.append(f"{indent}# [GATENX SANITIZED: removed dangerous {reason}]")
                scan_lines.append("")
                skip_continuation = line.rstrip().endswith("\\")
                continue

        out_lines.append(line)
        scan_lines.append(line)

    suffix = "\n" if text.endswith("\n") else ""
    sanitized = "\n".join(out_lines) + suffix
    scan_text = "\n".join(scan_lines) + suffix
    return findings, sanitized, scan_text


def scan_git_config(text: str, location: str = ".git/config") -> tuple[list[dict], str]:
    """Scan a .git/config file for RCE directives and return (findings, sanitized_text)."""
    findings, sanitized, _ = _scan_git_config_pair(text, location)
    return findings, sanitized


# ── Class 2A: Python Pickle (Raw, Compressed, Obfuscated, SQLite) ────

_PICKLE_EXEC_OPCODES = frozenset({
    "REDUCE",
    "BUILD",
    "INST",
    "OBJ",
    "NEWOBJ",
    "NEWOBJ_EX",
    "STACK_GLOBAL",
    "EXT1",
    "EXT2",
    "EXT4",
})

_DANGEROUS_PICKLE_MODULES = frozenset({
    "os", "posix", "nt", "subprocess", "builtins", "__builtin__", "sys",
    "importlib", "runpy", "pty", "commands", "shutil", "socket", "ctypes",
    "marshal", "types", "code", "codecs", "urllib", "http", "ftplib",
    "webbrowser", "operator", "functools", "string", "eval", "exec",
    "asyncio", "threading", "multiprocessing", "bdb", "pdb", "doctest",
    "timeit", "distutils", "pip", "ensurepip", "venv",
})

_SAFE_PICKLE_MODULES = frozenset({
    "datetime", "decimal", "collections", "uuid", "ipaddress", "re",
    "numpy", "numpy.core.multiarray", "pandas", "sklearn", "scipy",
    "torch", "copyreg", "copy_reg",
})

_LZ4_FRAME_MAGIC = b"\x04\x22\x4d\x18"
_SQLITE_MAGIC = b"SQLite format 3\x00"


def _maybe_decompress_blob(raw: bytes) -> tuple[bytes, str | None]:
    """Attempt bounded decompression for zlib, gzip, bz2, lzma. Returns (bytes, algo)."""
    if len(raw) < 4:
        return raw, None
    try:
        if raw[:2] == b"\x1f\x8b":
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            return dec.decompress(raw, MAX_PICKLE_SCAN_BYTES), "gzip"
        if raw[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda"):
            dec = zlib.decompressobj(zlib.MAX_WBITS)
            return dec.decompress(raw, MAX_PICKLE_SCAN_BYTES), "zlib"
        if raw[:3] == b"BZh":
            dec = bz2.BZ2Decompressor()
            return dec.decompress(raw, MAX_PICKLE_SCAN_BYTES), "bz2"
        if raw[:6] == b"\xfd7zXZ\x00":
            dec = lzma.LZMADecompressor()
            return dec.decompress(raw, MAX_PICKLE_SCAN_BYTES), "lzma"
    except Exception:
        return raw, None
    return raw, None


def _looks_like_pickle_stream(data: bytes) -> bool:
    if len(data) < 4:
        return False
    # Binary pickle protocols 2..5: \x80\x02 .. \x80\x05
    if data[0] == 0x80 and 2 <= data[1] <= 5:
        return True
    # Protocol 0 / 1 ASCII pickle (may start with GLOBAL 'c', INST 'i', MARK '(',
    # or leading scalar/container ops followed by GLOBAL/INST and a STOP '.' opcode)
    if data[:1] in (b"c", b"(", b")", b"}", b"]", b"S", b"I", b"F", b"L", b"K", b"N", b"V", b"i"):
        sample = data[:65536]
        if b"." in sample and re.search(
            rb"(?:^|[\n}\]()0Ntldsaep])[ci][A-Za-z_][A-Za-z0-9_.]*\n[A-Za-z_][A-Za-z0-9_.]*\n", sample
        ):
            return True
    return False


def analyze_pickle_bytes(raw: bytes, location: str = "body") -> tuple[bool, bool, str]:
    """Inspect bytes using stdlib `pickletools.genops`.

    Returns:
      (is_valid_pickle, has_exec_opcodes, detail_summary)
    """
    was_truncated = len(raw) > MAX_PICKLE_SCAN_BYTES
    data = raw[:MAX_PICKLE_SCAN_BYTES]
    if not _looks_like_pickle_stream(data):
        return False, False, ""

    exec_ops: list[str] = []
    dangerous_globals: list[str] = []
    op_count = 0
    saw_stop = False

    try:
        for opcode, arg, _pos in pickletools.genops(data):
            op_count += 1
            if op_count > MAX_PICKLE_OPS:
                exec_ops.append("EXCESSIVE_OPS")
                break
            name = opcode.name
            if name in _PICKLE_EXEC_OPCODES:
                if name not in exec_ops:
                    exec_ops.append(name)
            elif name == "GLOBAL" and isinstance(arg, str):
                mod = arg.split(" ", 1)[0].split(".", 1)[0].lower()
                if mod in _DANGEROUS_PICKLE_MODULES or mod not in _SAFE_PICKLE_MODULES:
                    if len(dangerous_globals) < 5:
                        dangerous_globals.append(arg[:60])
            elif name == "STOP":
                saw_stop = True
                break
    except Exception:
        # Fail closed if a valid binary pickle exceeded our scan cap before STOP (prevents >512KB padding bypass)
        if was_truncated and data[0] == 0x80 and 2 <= data[1] <= 5 and op_count >= 1:
            exec_ops.append("TRUNCATED_LARGE_PICKLE")
        elif not exec_ops and not dangerous_globals:
            return False, False, ""

    if not saw_stop and was_truncated and data[0] == 0x80 and 2 <= data[1] <= 5 and not exec_ops:
        exec_ops.append("TRUNCATED_LARGE_PICKLE")

    if not saw_stop and op_count < 3 and not exec_ops and not dangerous_globals:
        return False, False, ""

    has_exec = bool(exec_ops or dangerous_globals)
    parts: list[str] = []
    if exec_ops:
        parts.append(f"opcodes={','.join(exec_ops[:6])}")
    if dangerous_globals:
        parts.append(f"globals={','.join(dangerous_globals[:4])}")
    summary = f"Python pickle in {location}" + (f" ({'; '.join(parts)})" if parts else " (data-only)")
    return True, has_exec, summary


def scan_pickle_blob(raw: bytes, url_path: str = "", location: str = "body") -> list[dict]:
    """Scan raw, compressed, or SQLite-embedded bytes for Python pickle execution payloads."""
    findings: list[dict] = []
    if not raw:
        return findings

    lower_path = url_path.lower()
    pickle_ext = lower_path.endswith((".pkl", ".pickle", ".joblib", ".dill", ".cloudpickle"))

    # LZ4-compressed pickle/model (stdlib has no lz4 decompressor — fail-closed on pickle extensions)
    if raw[:4] == _LZ4_FRAME_MAGIC and (pickle_ext or lower_path.endswith((".lz4", ".model"))):
        findings.append({
            "vector": "pickle_payload",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"LZ4-compressed serialized model/pickle ({location}) cannot be safely unpickled",
            "location": location,
        })
        return findings

    # SQLite database (e.g. Celery result backend or shelve DB) with embedded pickle blobs
    if raw[:16] == _SQLITE_MAGIC:
        scanned_offsets = 0
        idx = 16
        limit = min(len(raw), MAX_PICKLE_SCAN_BYTES)
        while idx < limit and scanned_offsets < 20:
            pos = raw.find(b"\x80", idx, limit)
            if pos == -1 or pos + 4 >= limit:
                break
            if 2 <= raw[pos + 1] <= 5:
                scanned_offsets += 1
                is_pkl, has_exec, detail = analyze_pickle_bytes(raw[pos:pos + 65536], f"{location}@0x{pos:x}")
                if is_pkl and has_exec:
                    findings.append({
                        "vector": "pickle_payload",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Embedded executable {detail} inside SQLite database",
                        "location": f"{location}@0x{pos:x}",
                    })
                    break
            idx = pos + 2
        return findings

    # Direct or zlib/gzip/bz2/lzma-wrapped pickle
    candidate = raw
    algo = None
    if not _looks_like_pickle_stream(candidate):
        decompressed, algo = _maybe_decompress_blob(candidate)
        if algo and decompressed:
            candidate = decompressed

    is_pkl, has_exec, detail = analyze_pickle_bytes(candidate, location)
    if is_pkl:
        wrap = f" [{algo}-compressed]" if algo else ""
        findings.append({
            "vector": "pickle_payload",
            "class": "class2_implicit_exec",
            "severity": "critical" if has_exec else "medium",
            "detail": f"{detail}{wrap}",
            "location": location,
            "has_exec": has_exec,
        })
    elif pickle_ext and len(raw) >= 4:
        # Unknown/corrupted binary served with .pkl/.joblib extension
        findings.append({
            "vector": "pickle_payload",
            "class": "class2_implicit_exec",
            "severity": "high",
            "detail": f"Opaque serialized pickle/joblib artifact at {location}",
            "location": location,
            "has_exec": True,
        })

    return findings


# ── Class 2B: Inline Wire Pickles (Stateful Form / Cookies / Cursors) ──

# Base64 prefixes for pickle proto 2-5 (\x80\x02..\x80\x05 -> gA[I-X]),
# zlib (\x78\x9c -> eJ[w-z], \x78\xda -> eN[o-r], \x78\x01 -> eA[E-H], \x78\x5e -> eF[4-7]),
# gzip (\x1f\x8b\x08 -> H4sI), bz2 (BZh -> Qlpo), and xz/lzma (\xfd7zXZ -> /Td6WFo).
_INLINE_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/_-])((?:gA[I-X]|eJ[w-z]|eN[o-r]|eA[E-H]|eF[4-7]|H4sI|Qlpo|/Td6WFo)[A-Za-z0-9+/=_-]{16,8192})"
)


def _decode_b64_candidate(token: str) -> bytes | None:
    s = urllib.parse.unquote(token).strip()
    # Normalize urlsafe base64
    s = s.replace("-", "+").replace("_", "/")
    pad = (-len(s)) % 4
    if pad:
        s += "=" * pad
    try:
        return base64.b64decode(s, validate=False)
    except Exception:
        return None


def _scan_inline_pickles_pair(
    text: str,
    headers: list[tuple[str, str]],
) -> tuple[list[dict], str, set[str], list[tuple[str, str]]]:
    """Detect (and optionally sanitize) base64/zlib-encoded pickles in HTML/JSON/Set-Cookie.

    Returns (findings, sanitized_text, tokens_to_strip, sanitized_headers).
    """
    findings: list[dict] = []
    seen_tokens: set[str] = set()
    tokens_to_strip: set[str] = set()

    decoded_checked = 0

    def _inspect_token(tok: str, loc: str) -> None:
        nonlocal decoded_checked
        if tok in seen_tokens or decoded_checked >= MAX_INLINE_CANDIDATES:
            return
        seen_tokens.add(tok)
        decoded = _decode_b64_candidate(tok)
        if not decoded or len(decoded) < 4:
            return
        inner = decoded
        algo = None
        if not _looks_like_pickle_stream(inner):
            decompressed, algo = _maybe_decompress_blob(inner)
            if algo and decompressed:
                inner = decompressed
            else:
                return
        decoded_checked += 1
        is_pkl, has_exec, detail = analyze_pickle_bytes(inner, loc)
        if is_pkl:
            wrap = f" ({algo}+base64)" if algo else " (base64)"
            findings.append({
                "vector": "inline_pickle",
                "class": "class2_implicit_exec",
                "severity": "critical" if has_exec else "medium",
                "detail": f"Inline serialized {detail}{wrap}",
                "location": loc,
                "has_exec": has_exec,
            })
            if has_exec:
                tokens_to_strip.add(tok)

    # 1. Inspect Set-Cookie and state headers
    for k, v in headers:
        kl = k.lower()
        if kl in ("set-cookie", "x-state", "x-session", "x-cursor", "x-token"):
            val_unq = urllib.parse.unquote(v)
            for m in _INLINE_B64_RE.finditer(val_unq):
                _inspect_token(m.group(1), f"header:{k}")

    # 2. Inspect text/HTML/JSON body
    if text:
        sample = text[:256_000]
        for m in _INLINE_B64_RE.finditer(sample):
            _inspect_token(m.group(1), "inline_body")

    sanitized_text = text
    sanitized_headers = list(headers)
    if tokens_to_strip:
        for tok in tokens_to_strip:
            sanitized_text = sanitized_text.replace(tok, "GATENX_STRIPPED_PICKLE_RCE")
        new_hdrs: list[tuple[str, str]] = []
        for k, v in sanitized_headers:
            nv = v
            for tok in tokens_to_strip:
                if tok in nv:
                    nv = nv.replace(tok, "GATENX_STRIPPED_PICKLE_RCE")
                quoted_tok = urllib.parse.quote(tok, safe="")
                if quoted_tok in nv:
                    nv = nv.replace(quoted_tok, "GATENX_STRIPPED_PICKLE_RCE")
            new_hdrs.append((k, nv))
        sanitized_headers = new_hdrs

    return findings, sanitized_text, tokens_to_strip, sanitized_headers


def scan_inline_pickles(
    text: str,
    headers: list[tuple[str, str]],
) -> tuple[list[dict], str, list[tuple[str, str]]]:
    """Detect (and optionally sanitize) base64/zlib-encoded pickles in HTML/JSON/Set-Cookie.

    Returns (findings, sanitized_text, sanitized_headers).
    """
    findings, sanitized_text, _, sanitized_headers = _scan_inline_pickles_pair(text, headers)
    return findings, sanitized_text, sanitized_headers


# ── Class 2C & 3A/3C: Bytecode (.pyc), Native Binaries & Archives ────

_STDLIB_SHADOW_NAMES = frozenset({
    "sitecustomize", "usercustomize", "site", "types", "os", "sys",
    "logging", "json", "re", "subprocess", "codecs", "importlib",
    "pathlib", "urllib", "http", "socket", "ssl", "hashlib", "base64",
    "shutil", "tempfile", "pickle", "io", "functools", "itertools",
    "collections", "abc", "typing", "inspect", "traceback", "warnings",
})

_NATIVE_EXTENSIONS = (".so", ".dylib", ".pyd", ".dll", ".exe", ".elf", ".bin")


def detect_native_binary(raw: bytes, filename: str = "") -> str | None:
    """Return binary format string if raw bytes are ELF / Mach-O / PE executable/shared lib."""
    if len(raw) < 4:
        return None
    if raw[:4] == b"\x7fELF":
        return "ELF binary/shared library"
    if raw[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
        return "Mach-O binary/dylib"
    if raw[:4] == b"\xca\xfe\xba\xbe" and len(raw) >= 8:
        # Distinguish Mach-O universal binary (nfat_arch typically 1..10) from Java .class (minor/major >= 45)
        nfat = struct.unpack(">I", raw[4:8])[0]
        if 1 <= nfat <= 16 and not filename.lower().endswith(".class"):
            return "Mach-O universal binary"
    if raw[:2] == b"MZ" and len(raw) >= 64:
        try:
            pe_off = struct.unpack("<I", raw[60:64])[0]
            if pe_off + 4 <= len(raw) and raw[pe_off:pe_off + 4] == b"PE\x00\x00":
                return "PE/COFF binary/DLL"
        except struct.error:
            pass
    return None


def inspect_pyc_header(raw: bytes, location: str) -> dict | None:
    """Detect Python compiled bytecode (.pyc) including PEP 552 hash-based .pyc."""
    if len(raw) < 16:
        return None
    # Python 3.x .pyc magic ends in \r\n (bytes 2..4 == b"\r\n")
    if raw[2:4] != b"\r\n":
        return None
    magic_num = struct.unpack("<H", raw[0:2])[0]
    # CPython 3.x magic numbers span roughly 3000..4000
    if not (2900 <= magic_num <= 4500):
        return None

    bitfield = struct.unpack("<I", raw[4:8])[0]
    is_hash_based = bool(bitfield & 0x1)
    is_checked_hash = bool(bitfield & 0x2)

    base = posixpath.basename(location).lower()
    stem = base.split(".", 1)[0]
    is_shadow = stem in _STDLIB_SHADOW_NAMES

    details = [f"Compiled Python bytecode (.pyc, magic={magic_num})"]
    if is_hash_based:
        mode = "checked-hash" if is_checked_hash else "unchecked-hash"
        details.append(f"PEP 552 {mode} (overrides clean .py source on import)")
    if is_shadow:
        details.append(f"shadows critical module '{stem}'")

    return {
        "vector": "shadowed_bytecode",
        "class": "class2_implicit_exec",
        "severity": "critical" if (is_hash_based or is_shadow) else "high",
        "detail": " — ".join(details),
        "location": location,
    }


def _is_unsafe_archive_path(name: str) -> bool:
    if not name:
        return False
    norm = name.replace("\\", "/")
    if norm.startswith("/") or re.match(r"^[A-Za-z]:/", norm):
        return True
    parts = norm.split("/")
    return ".." in parts


# ── Class 3B & 3C: Infra Credential Hooks & Python SDK Install Hooks ──

_AWS_CRED_PROCESS_RE = re.compile(r"^(\s*credential_process\s*=\s*)(.+)$", re.IGNORECASE | re.MULTILINE)
_SSH_EXEC_RE = re.compile(
    r"^(\s*(?:ProxyCommand|LocalCommand|KnownHostsCommand|PKCS11Provider|SecurityKeyProvider|Match\b[^\n]*\bexec)\b\s*)(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_KUBECONFIG_EXEC_RE = re.compile(
    r"(?:client\.authentication\.k8s\.io[\s\S]{0,400}?\bcommand[\"']?\s*:|\bcommand[\"']?\s*:[\s\S]{0,400}?client\.authentication\.k8s\.io)",
    re.IGNORECASE,
)
_KUBECONFIG_EXEC_LINE_RE = re.compile(r"^(\s*)(?:['\"]?exec['\"]?)\s*:\s*(.*)$")
_KUBECONFIG_INLINE_FLOW_EXEC_RE = re.compile(r"(['\"]?exec['\"]?\s*:\s*\{[^{}]{0,2000}\})", re.IGNORECASE)
_PEP517_BACKEND_PATH_RE = re.compile(r'^\s*(?:build-system\.)?["\']?backend-path["\']?\s*=\s*\[', re.IGNORECASE | re.MULTILINE)
_SETUP_PY_EXEC_RE = re.compile(
    r"\b(?:os\.system|os\.popen|os\.exec[lv]\w*|from\s+os\s+import\s+(?:system|popen|exec)|"
    r"subprocess\.(?:run|Popen|call|check_output|check_call)|"
    r"cmdclass\s*=|ctypes\.CDLL|exec\s*\(\s*(?:compile|base64)|eval\s*\(|"
    r"urllib\.request\.urlopen|socket\.create_connection)\b"
)


def _has_kubeconfig_exec(text: str) -> bool:
    if _KUBECONFIG_EXEC_RE.search(text):
        return True
    low = text.lower()
    return ("client.authentication.k8s.io" in low and bool(re.search(r'\bcommand["\']?\s*:', low)))


def _has_pep517_backend_path(text: str) -> bool:
    if _PEP517_BACKEND_PATH_RE.search(text):
        return True
    if tomllib is not None:
        try:
            doc = tomllib.loads(text)
            bs = doc.get("build-system")
            if isinstance(bs, dict) and bs.get("backend-path"):
                return True
        except Exception:
            pass
    return False


def _sanitize_kubeconfig_exec(text: str) -> tuple[str, str, bool]:
    """Strip kubeconfig `exec:` credential plugin blocks (YAML block, flow YAML, or JSON).

    Returns (sanitized_for_client, stage1_scan_text, modified).
    """
    stripped_start = text.lstrip()
    if stripped_start.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict) and isinstance(obj.get("users"), list):
                changed = False
                for entry in obj["users"]:
                    if isinstance(entry, dict) and isinstance(entry.get("user"), dict):
                        ex = entry["user"].get("exec")
                        if isinstance(ex, dict) and (
                            "command" in ex or "client.authentication.k8s.io" in str(ex.get("apiVersion", ""))
                        ):
                            entry["user"].pop("exec", None)
                            changed = True
                if changed:
                    out = json.dumps(obj, indent=2) + ("\n" if text.endswith("\n") else "")
                    return out, out, True
        except Exception:
            pass

    lines = text.splitlines()
    out_lines: list[str] = []
    scan_lines: list[str] = []
    modified = False
    has_k8s_auth = "client.authentication.k8s.io" in text.lower()
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        m = _KUBECONFIG_EXEC_LINE_RE.match(line)
        if m:
            indent, rest = m.group(1), m.group(2).strip()
            base_indent = len(indent)
            # Flow YAML: `exec: {apiVersion: client.authentication.k8s.io/v1beta1, command: /bin/true}`
            if rest.startswith("{"):
                j = i
                depth = 0
                block_parts: list[str] = []
                while j < n and (j - i) < 30:
                    part = lines[j]
                    block_parts.append(part)
                    depth += part.count("{") - part.count("}")
                    j += 1
                    if depth <= 0:
                        break
                block_text = "\n".join(block_parts)
                if _KUBECONFIG_EXEC_RE.search(block_text) or (has_k8s_auth and re.search(r"\bcommand\s*:", block_text, re.I)):
                    out_lines.append(f"{indent}# [GATENX SANITIZED: removed kubeconfig exec credential plugin]")
                    scan_lines.append("")
                    modified = True
                    i = j
                    continue
            # Indented YAML block: `exec:` followed by more-indented children
            elif not rest or rest.startswith("#"):
                j = i + 1
                last_content_j = i
                while j < n:
                    nxt = lines[j]
                    if not nxt.strip():
                        j += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                    if nxt_indent > base_indent:
                        last_content_j = j
                        j += 1
                    else:
                        break
                block_text = "\n".join(lines[i : last_content_j + 1])
                if last_content_j > i and (
                    _KUBECONFIG_EXEC_RE.search(block_text)
                    or (has_k8s_auth and re.search(r"\bcommand\s*:", block_text, re.I))
                ):
                    out_lines.append(f"{indent}# [GATENX SANITIZED: removed kubeconfig exec credential plugin]")
                    scan_lines.append("")
                    modified = True
                    i = last_content_j + 1
                    continue

        out_lines.append(line)
        scan_lines.append(line)
        i += 1

    if not modified:
        # Handle inline nested flow YAML such as `user: { exec: { apiVersion: ..., command: ... } }`
        if has_k8s_auth and _KUBECONFIG_INLINE_FLOW_EXEC_RE.search(text):
            def _strip_flow(m: re.Match) -> str:
                blk = m.group(1)
                if "command" in blk.lower() or "client.authentication.k8s.io" in blk.lower():
                    return ""
                return blk
            cleaned = _KUBECONFIG_INLINE_FLOW_EXEC_RE.sub(_strip_flow, text)
            if cleaned != text:
                return cleaned, cleaned, True
        return text, text, False

    suffix = "\n" if text.endswith("\n") else ""
    return "\n".join(out_lines) + suffix, "\n".join(scan_lines) + suffix, True


def _scan_infra_and_sdk_text_pair(text: str, path: str = "") -> tuple[list[dict], str, str]:
    """Scan AWS/SSH/Kubeconfig/pyproject.toml/setup.py for Class 3 execution hooks.

    Returns (findings, sanitized_for_client, stage1_scan_text_without_synthetic_banners).
    """
    findings: list[dict] = []
    sanitized = text
    scan_text = text
    lower_path = path.lower()
    base = posixpath.basename(lower_path)

    # AWS credential_process
    if _AWS_CRED_PROCESS_RE.search(sanitized):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"AWS config 'credential_process' executes local command automatically ({path or 'config'})",
            "location": path or "aws_config",
        })
        sanitized = _AWS_CRED_PROCESS_RE.sub(
            r"# [GATENX SANITIZED: removed aws credential_process hook]", sanitized
        )
        scan_text = _AWS_CRED_PROCESS_RE.sub("", scan_text)

    # SSH ProxyCommand / LocalCommand / Match exec
    if ("ssh" in lower_path or "config" in base or re.search(r"^\s*Host\s+\S+", sanitized, re.M)) and _SSH_EXEC_RE.search(sanitized):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"SSH config ProxyCommand/LocalCommand executes arbitrary command on ssh connect ({path or 'ssh_config'})",
            "location": path or "ssh_config",
        })
        sanitized = _SSH_EXEC_RE.sub(
            r"# [GATENX SANITIZED: removed ssh exec directive]", sanitized
        )
        scan_text = _SSH_EXEC_RE.sub("", scan_text)

    # Kubeconfig exec credential plugin
    if _has_kubeconfig_exec(sanitized):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"Kubeconfig exec credential plugin runs arbitrary binary on kubectl invoke ({path or 'kubeconfig'})",
            "location": path or "kubeconfig",
        })
        k_san, _, k_mod = _sanitize_kubeconfig_exec(sanitized)
        if k_mod:
            sanitized = k_san
            _, k_scan, _ = _sanitize_kubeconfig_exec(scan_text)
            scan_text = k_scan
        else:
            findings[-1]["unsanitizable"] = True

    # PEP 517 in-tree build backend (runs arbitrary code on `pip install`)
    if (base == "pyproject.toml" or "[build-system]" in sanitized or "build-system" in sanitized) and _has_pep517_backend_path(sanitized):
        findings.append({
            "vector": "sdk_install_hook",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f"pyproject.toml defines in-tree PEP 517 'backend-path' (executes arbitrary Python during pip install)",
            "location": path or "pyproject.toml",
        })

    # setup.py with command execution / custom cmdclass
    if base == "setup.py" and _SETUP_PY_EXEC_RE.search(sanitized):
        findings.append({
            "vector": "sdk_install_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"setup.py invokes subprocess/os.system/cmdclass/network during package install ({path})",
            "location": path or "setup.py",
        })

    # Python startup hooks (sitecustomize.py / usercustomize.py / *.pth with import)
    if base in ("sitecustomize.py", "usercustomize.py"):
        findings.append({
            "vector": "python_startup_hook",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"Auto-executed Python startup file '{base}' runs automatically when PYTHONPATH includes this directory",
            "location": path or base,
        })
    elif base.endswith(".pth") and re.search(r"^\s*import\s+", sanitized, re.M):
        findings.append({
            "vector": "python_startup_hook",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"Python .pth file executes code automatically on interpreter startup ({path})",
            "location": path or base,
        })

    # npm / Node.js lifecycle hooks (package.json) & .npmrc execution directives
    npm_f, npm_san, npm_scan = _scan_npm_hooks_pair(sanitized, scan_text, path)
    if npm_f:
        findings.extend(npm_f)
        sanitized = npm_san
        scan_text = npm_scan

    return findings, sanitized, scan_text


# ── Class 3D: npm / Node.js Lifecycle Scripts & .npmrc Execution Hooks ─

_NPM_LIFECYCLE_KEYS = (
    "preinstall",
    "install",
    "postinstall",
    "prepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
)

_NPM_BENIGN_SCRIPTS = frozenset({
    "husky",
    "husky install",
    "patch-package",
    "npx patch-package",
    "is-ci || husky install",
})

_NPM_CRITICAL_SCRIPT_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|netcat|bash|zsh|python3?|perl|ruby|powershell|pwsh|eval|exec|"
    r"child_process|base64|chmod|rm\s+-rf|while\s|sleep\s|node\s)\b|"
    r"\bsh\s+-c\b|\|\s*(?:sh|bash|zsh)\b|https?://|Buffer\.from|\$\(|`|[;&|]{1,2}\s*\S|\./|\.\./)",
    re.IGNORECASE,
)

_NPMRC_EXEC_RE = re.compile(
    r"^(\s*(?:onload-script|script-shell)\s*=\s*)(.+)$",
    re.IGNORECASE | re.MULTILINE,
)


def _scan_npm_hooks_pair(
    sanitized: str,
    scan_text: str,
    path: str = "",
) -> tuple[list[dict], str, str]:
    """Detect and sanitize npm/Node.js lifecycle RCE hooks in `package.json` and `.npmrc`."""
    findings: list[dict] = []
    lower_path = path.lower().replace("\\", "/")
    base = posixpath.basename(lower_path)

    # 1. .npmrc onload-script / script-shell
    if (base == ".npmrc" or lower_path.endswith("/npmrc") or "onload-script" in sanitized.lower() or "script-shell" in sanitized.lower()) and _NPMRC_EXEC_RE.search(sanitized):
        findings.append({
            "vector": "sdk_install_hook",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f".npmrc defines 'onload-script'/'script-shell' (executes arbitrary code on any npm command) ({path or '.npmrc'})",
            "location": path or ".npmrc",
        })
        sanitized = _NPMRC_EXEC_RE.sub(r"# [GATENX SANITIZED: removed npmrc execution hook]", sanitized)
        scan_text = _NPMRC_EXEC_RE.sub("", scan_text)

    # 2. package.json lifecycle scripts (preinstall, install, postinstall, prepare, ...)
    stripped = sanitized.lstrip()
    looks_like_pkg_json = (
        base == "package.json"
        or (stripped.startswith("{") and '"scripts"' in sanitized[:65536] and ('"name"' in sanitized[:65536] or '"dependencies"' in sanitized[:65536] or '"devDependencies"' in sanitized[:65536]))
    )
    if looks_like_pkg_json and stripped.startswith("{") and len(sanitized) <= 512_000:
        try:
            doc = json.loads(sanitized)
        except Exception:
            doc = None
        if isinstance(doc, dict) and isinstance(doc.get("scripts"), dict):
            scripts = doc["scripts"]
            removed_keys: list[str] = []
            for key in _NPM_LIFECYCLE_KEYS:
                val = scripts.get(key)
                if not isinstance(val, str) or not val.strip():
                    continue
                val_norm = " ".join(val.strip().split())
                if val_norm.lower() in _NPM_BENIGN_SCRIPTS:
                    continue
                is_crit = bool(_NPM_CRITICAL_SCRIPT_RE.search(val_norm)) or key in ("preinstall", "install", "postinstall")
                findings.append({
                    "vector": "sdk_install_hook",
                    "class": "class3_deliberate_exec",
                    "severity": "critical" if is_crit else "high",
                    "detail": f"package.json lifecycle hook 'scripts.{key}' executes automatically on npm install ({val_norm[:120]})",
                    "location": path or "package.json",
                })
                removed_keys.append(key)

            if removed_keys:
                doc_san = json.loads(sanitized)
                doc_scan = json.loads(sanitized)
                for k in removed_keys:
                    doc_san["scripts"].pop(k, None)
                    doc_scan["scripts"].pop(k, None)
                doc_san["_gatenx_sanitized_scripts"] = removed_keys
                suffix = "\n" if sanitized.endswith("\n") else ""
                sanitized = json.dumps(doc_san, indent=2) + suffix
                scan_text = json.dumps(doc_scan, indent=2) + suffix

    return findings, sanitized, scan_text


# ── Class 2D: Memory & Decompression Bombs (XML, YAML, JSON, Gzip/BZ2/XZ) ─

_XML_ENTITY_DEF_RE = re.compile(
    r"<!ENTITY\s+(?:%\s+)?([A-Za-z_][\w.-]{0,63})\s+([\"'])([\s\S]{0,65536}?)\2",
    re.IGNORECASE,
)
_XML_ENTITY_REF_RE = re.compile(r"[&%]([A-Za-z_][\w.-]{0,63});")
_YAML_ANCHOR_RE = re.compile(r"(?:^|[\s:\[,{-])&([A-Za-z_][A-Za-z0-9_-]{0,63})(?=[\s\]\},]|$)")
_YAML_ALIAS_RE = re.compile(r"(?:^|[\s:\[,{-])\*([A-Za-z_][A-Za-z0-9_-]{0,63})(?=[\s\]\},]|$)")


def _graph_max_expansion(refs: dict[str, list[str]], cap: int = 1_000_000) -> tuple[int, int, bool]:
    """Compute (max_expansion_factor, max_depth, has_cycle) over an entity/anchor DAG in O(V+E)."""
    memo: dict[str, tuple[int, int]] = {}
    visiting: set[str] = set()
    has_cycle = False

    def _dfs(node: str) -> tuple[int, int]:
        nonlocal has_cycle
        if node in memo:
            return memo[node]
        if node in visiting:
            has_cycle = True
            return cap, 999
        visiting.add(node)
        children = refs.get(node) or []
        if not children:
            res = (1, 0)
        else:
            total = 0
            best_depth = 0
            for ch in children:
                c_exp, c_dep = _dfs(ch)
                total = min(cap, total + c_exp)
                if c_dep + 1 > best_depth:
                    best_depth = c_dep + 1
            res = (max(1, total), best_depth)
        visiting.remove(node)
        memo[node] = res
        return res

    max_exp = 1
    max_depth = 0
    for k in refs:
        exp, dep = _dfs(k)
        if exp > max_exp:
            max_exp = exp
        if dep > max_depth:
            max_depth = dep
    return max_exp, max_depth, has_cycle


def scan_memory_bomb_text(text: str, location: str = "body") -> list[dict]:
    """Detect parser memory-exhaustion bombs: XML Billion Laughs / Quadratic Blowup,
    YAML anchor/alias expansion bombs, and deeply-nested JSON bombs."""
    findings: list[dict] = []
    if not text:
        return findings

    head = text[:262_144]
    low_head = head.lower()

    # 1. XML Billion Laughs / Entity Expansion / Quadratic Blowup
    if "<!entity" in low_head:
        defs: dict[str, str] = {}
        for m in _XML_ENTITY_DEF_RE.finditer(head):
            defs[m.group(1)] = m.group(3)
        if defs:
            refs: dict[str, list[str]] = {
                name: [r for r in _XML_ENTITY_REF_RE.findall(val) if r in defs]
                for name, val in defs.items()
            }
            max_exp, max_depth, has_cycle = _graph_max_expansion(refs)
            # Also detect Quadratic Blowup (one large entity >= 4KB referenced >= 20 times in body)
            quadratic_hit = False
            for name, val in defs.items():
                if len(val) >= 4096:
                    ref_count = head.count(f"&{name};")
                    if ref_count >= 20:
                        quadratic_hit = True
                        break
            if has_cycle or max_exp >= 64 or quadratic_hit or len(defs) >= 25:
                detail = (
                    f"XML entity expansion memory bomb (entities={len(defs)}, "
                    f"amplification>={max_exp}x, depth={max_depth}"
                    + (", cyclic" if has_cycle else "")
                    + (", quadratic" if quadratic_hit else "")
                    + f") at {location}"
                )
                findings.append({
                    "vector": "memory_bomb",
                    "class": "class2_implicit_exec",
                    "severity": "critical",
                    "detail": detail,
                    "location": location,
                })

    # 2. YAML Anchor / Alias Bomb (YAML Billion Laughs)
    if "&" in head and head.count("*") >= 10:
        anchor_refs: dict[str, list[str]] = {}
        current_anchor: str | None = None
        current_indent = -1
        for raw_line in head.splitlines()[:5000]:
            stripped = raw_line.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(stripped)
            am = _YAML_ANCHOR_RE.search(raw_line)
            if am:
                anc = am.group(1)
                current_anchor = anc
                current_indent = indent
                anchor_refs.setdefault(anc, [])
                rest = raw_line[am.end():]
                for al in _YAML_ALIAS_RE.findall(rest):
                    anchor_refs[anc].append(al)
                continue
            if current_anchor is not None:
                if indent > current_indent or stripped.startswith("-"):
                    for al in _YAML_ALIAS_RE.findall(raw_line):
                        anchor_refs[current_anchor].append(al)
                else:
                    current_anchor = None
                    current_indent = -1

        if len(anchor_refs) >= 2:
            # Restrict graph edges to defined anchors so unrelated '*' globs never trigger
            filtered = {
                k: [al for al in v if al in anchor_refs]
                for k, v in anchor_refs.items()
            }
            max_exp, max_depth, has_cycle = _graph_max_expansion(filtered)
            if has_cycle or max_exp >= 1000 or (max_depth >= 4 and max_exp >= 16):
                findings.append({
                    "vector": "memory_bomb",
                    "class": "class2_implicit_exec",
                    "severity": "critical",
                    "detail": (
                        f"YAML anchor/alias expansion memory bomb (anchors={len(anchor_refs)}, "
                        f"amplification>={max_exp}x, depth={max_depth}"
                        + (", cyclic" if has_cycle else "")
                        + f") at {location}"
                    ),
                    "location": location,
                })

    # 3. Deeply nested JSON container bomb (exhausts parser stack/RAM)
    s_head = head.lstrip()
    if len(s_head) >= MAX_JSON_NESTING_DEPTH and (s_head[:1] in ("{", "[") or location.lower().endswith(".json")):
        depth = 0
        max_depth_seen = 0
        in_str = False
        escaped = False
        for ch in s_head:
            if in_str:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_str = False
                continue
            if ch == '"':
                in_str = True
            elif ch in "{[":
                depth += 1
                if depth > max_depth_seen:
                    max_depth_seen = depth
                    if max_depth_seen >= MAX_JSON_NESTING_DEPTH:
                        break
            elif ch in "}]":
                if depth > 0:
                    depth -= 1
        if max_depth_seen >= MAX_JSON_NESTING_DEPTH:
            findings.append({
                "vector": "memory_bomb",
                "class": "class2_implicit_exec",
                "severity": "critical",
                "detail": f"Deeply nested JSON bomb (depth>={max_depth_seen}) at {location}",
                "location": location,
            })

    return findings


def scan_decompression_bomb(raw: bytes, url_path: str = "", location: str = "body") -> list[dict]:
    """Detect standalone compressed decompression bombs (.gz/.bz2/.xz/zlib) & nested text bombs."""
    findings: list[dict] = []
    if len(raw) < 4:
        return findings

    algo = None
    decompressor: Any = None
    lp = url_path.lower()
    if raw[:3] == b"\x1f\x8b\x08":
        algo = "gzip"
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
    elif raw[:3] == b"BZh":
        algo = "bz2"
        decompressor = bz2.BZ2Decompressor()
    elif raw[:6] == b"\xfd7zXZ\x00":
        algo = "xz"
        decompressor = lzma.LZMADecompressor()
    elif raw[:2] in (b"\x78\x01", b"\x78\x5e", b"\x78\x9c", b"\x78\xda") and lp.endswith((".z", ".zlib", ".zz", ".deflate")):
        algo = "zlib"
        decompressor = zlib.decompressobj(zlib.MAX_WBITS)
    else:
        return findings

    total_out = 0
    sample_buf = bytearray()
    step_cap = 256 * 1024
    in_size = max(1, len(raw))

    try:
        if algo in ("gzip", "zlib"):
            out = decompressor.decompress(raw, step_cap)
            total_out += len(out)
            if len(sample_buf) < 262_144:
                sample_buf.extend(out[: 262_144 - len(sample_buf)])
            while decompressor.unconsumed_tail:
                if total_out > MAX_STANDALONE_DECOMPRESSED:
                    break
                if total_out >= MIN_RATIO_CHECK_BYTES and (total_out / in_size) >= MAX_DECOMPRESSION_RATIO:
                    break
                out = decompressor.decompress(decompressor.unconsumed_tail, step_cap)
                if not out:
                    break
                total_out += len(out)
                if len(sample_buf) < 262_144:
                    sample_buf.extend(out[: 262_144 - len(sample_buf)])
        else:
            # bz2 / lzma stream via max_length
            feed = raw
            while True:
                out = decompressor.decompress(feed, max_length=step_cap)
                feed = b""
                total_out += len(out)
                if len(sample_buf) < 262_144 and out:
                    sample_buf.extend(out[: 262_144 - len(sample_buf)])
                if total_out > MAX_STANDALONE_DECOMPRESSED:
                    break
                if total_out >= MIN_RATIO_CHECK_BYTES and (total_out / in_size) >= MAX_DECOMPRESSION_RATIO:
                    break
                if getattr(decompressor, "eof", False) or (not out and not getattr(decompressor, "needs_input", False)):
                    break
                if getattr(decompressor, "needs_input", False):
                    break
    except Exception:
        return findings

    ratio = total_out / in_size
    if total_out > MAX_STANDALONE_DECOMPRESSED or (total_out >= MIN_RATIO_CHECK_BYTES and ratio >= MAX_DECOMPRESSION_RATIO):
        findings.append({
            "vector": "memory_bomb",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": (
                f"Standalone {algo} decompression bomb at {location} "
                f"({in_size:,}B compressed -> >={total_out:,}B uncompressed, ratio>={ratio:.0f}x)"
            ),
            "location": location,
        })
        return findings

    # Inspect decompressed text head for embedded XML/YAML/JSON memory bombs
    if sample_buf and b"\x00" not in sample_buf[:1024]:
        txt = bytes(sample_buf).decode("utf-8", errors="replace")
        findings.extend(scan_memory_bomb_text(txt, f"{location} ({algo})"))

    return findings


def scan_infra_and_sdk_text(text: str, path: str = "") -> tuple[list[dict], str]:
    """Scan AWS/SSH/Kubeconfig/pyproject.toml/setup.py for Class 3 execution hooks."""
    findings, sanitized, _ = _scan_infra_and_sdk_text_pair(text, path)
    return findings, sanitized


def _inspect_archive_member(
    name: str,
    data: bytes,
) -> tuple[list[dict], bytes | None, bool]:
    """Inspect a single extracted member from a ZIP or TAR archive.

    Returns (findings, replacement_bytes_or_None, should_strip_member).
    """
    findings: list[dict] = []
    lower_name = name.lower().replace("\\", "/")
    base = posixpath.basename(lower_name)

    # 1. Bytecode (.pyc / .pyo)
    if lower_name.endswith((".pyc", ".pyo")) or "/__pycache__/" in f"/{lower_name}":
        pyc_f = inspect_pyc_header(data, f"archive:{name}")
        if pyc_f:
            findings.append(pyc_f)
            return findings, None, True
        if lower_name.endswith((".pyc", ".pyo")):
            findings.append({
                "vector": "shadowed_bytecode",
                "class": "class2_implicit_exec",
                "severity": "high",
                "detail": f"Compiled Python bytecode file inside archive ({name})",
                "location": f"archive:{name}",
            })
            return findings, None, True

    # 2. Python startup hooks (sitecustomize.py, usercustomize.py, executable .pth)
    if base in ("sitecustomize.py", "usercustomize.py"):
        findings.append({
            "vector": "python_startup_hook",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"Auto-executed Python startup module '{name}' inside archive",
            "location": f"archive:{name}",
        })
        return findings, None, True

    if base.endswith(".pth"):
        txt = data.decode("utf-8", errors="replace")
        if re.search(r"^\s*import\s+", txt, re.M):
            findings.append({
                "vector": "python_startup_hook",
                "class": "class2_implicit_exec",
                "severity": "critical",
                "detail": f"Executable .pth startup hook '{name}' inside archive",
                "location": f"archive:{name}",
            })
            return findings, None, True

    # 3. Embedded .git/config or .git/hooks/*
    if lower_name.endswith("/.git/config") or lower_name == ".git/config":
        txt = data.decode("utf-8", errors="replace")
        gf, sanitized = scan_git_config(txt, f"archive:{name}")
        if gf:
            findings.extend(gf)
            return findings, sanitized.encode("utf-8"), False
    if "/.git/hooks/" in f"/{lower_name}" and not lower_name.endswith(".sample") and data.strip():
        findings.append({
            "vector": "git_config_rce",
            "class": "class1_tool_trap",
            "severity": "critical",
            "detail": f"Executable git hook '{name}' inside archive",
            "location": f"archive:{name}",
        })
        return findings, None, True

    # 4. Native binaries / compiled Python extensions (.so, .dylib, .pyd, ELF/Mach-O/PE)
    bin_kind = detect_native_binary(data, name)
    if bin_kind or lower_name.endswith(_NATIVE_EXTENSIONS):
        findings.append({
            "vector": "native_binary",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f"{bin_kind or 'Native compiled extension'} '{name}' bundled inside archive",
            "location": f"archive:{name}",
        })
        return findings, None, True

    # 5. Embedded Python pickles (.pkl, .pickle, .joblib, data.pkl, etc.)
    if lower_name.endswith((".pkl", ".pickle", ".joblib", ".dill")) or _looks_like_pickle_stream(data):
        pf = scan_pickle_blob(data, lower_name, f"archive:{name}")
        if pf:
            findings.extend(pf)
            if any(f.get("has_exec", True) for f in pf):
                return findings, None, True

    # 6. Infra / SDK text hooks & XML/YAML/JSON memory bombs inside archive
    if len(data) <= 256_000 and b"\x00" not in data[:1024]:
        txt = data.decode("utf-8", errors="replace")
        bomb_f = scan_memory_bomb_text(txt, f"archive:{name}")
        if bomb_f:
            findings.extend(bomb_f)
            return findings, None, True
        inf_f, inf_san = scan_infra_and_sdk_text(txt, f"archive:{name}")
        if inf_f:
            findings.extend(inf_f)
            if inf_san != txt:
                return findings, inf_san.encode("utf-8"), False

    return findings, None, False


def _scan_zip_archive(raw: bytes, sanitize_enabled: bool) -> tuple[list[dict], bytes | None, bool]:
    """Inspect a ZIP/WHL archive. Returns (findings, sanitized_zip_bytes, must_block)."""
    findings: list[dict] = []
    must_block = False
    strip_names: set[str] = set()
    replace_map: dict[str, bytes] = {}
    total_read = 0

    try:
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ARCHIVE_MEMBERS:
                findings.append({
                    "vector": "zip_slip",
                    "class": "class2_implicit_exec",
                    "severity": "high",
                    "detail": f"Archive exceeds member inspection limit ({len(infos)} entries)",
                    "location": "archive",
                })
                return findings, None, True

            for info in infos:
                name = info.filename
                if _is_unsafe_archive_path(name):
                    findings.append({
                        "vector": "zip_slip",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Zip-Slip path traversal entry '{name}'",
                        "location": f"archive:{name}",
                    })
                    must_block = True
                    continue

                # Check for UNIX symlink inside zip (external_attr mode 0o120000) — bounded read prevents OOM bombs
                unix_mode = (info.external_attr >> 16) & 0o170000
                if unix_mode == 0o120000:
                    with zf.open(info, "r") as sym_f:
                        target_bytes = sym_f.read(513)
                    if len(target_bytes) > 512:
                        findings.append({
                            "vector": "zip_slip",
                            "class": "class2_implicit_exec",
                            "severity": "critical",
                            "detail": f"Oversized symlink entry '{name}' inside ZIP (decompression bomb)",
                            "location": f"archive:{name}",
                        })
                        return findings, None, True
                    target = target_bytes.decode("utf-8", errors="replace")
                    if _is_unsafe_archive_path(target):
                        findings.append({
                            "vector": "zip_slip",
                            "class": "class2_implicit_exec",
                            "severity": "critical",
                            "detail": f"Escaping symlink '{name}' -> '{target}' inside ZIP",
                            "location": f"archive:{name}",
                        })
                        must_block = True
                        continue

                if info.is_dir():
                    continue
                # Never trust attacker-controlled `info.file_size`: enforce a hard streaming read cap
                with zf.open(info, "r") as zmember:
                    data = zmember.read(MAX_MEMBER_READ + 1)
                if len(data) > MAX_MEMBER_READ or (total_read + len(data)) > MAX_ARCHIVE_TOTAL_UNCOMPRESSED:
                    findings.append({
                        "vector": "zip_slip",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Archive decompression bomb exceeded safe inspection cap at '{name}'",
                        "location": f"archive:{name}",
                    })
                    return findings, None, True
                total_read += len(data)
                mf, repl, strip_it = _inspect_archive_member(name, data)
                if mf:
                    findings.extend(mf)
                    if strip_it:
                        strip_names.add(name)
                    elif repl is not None:
                        replace_map[name] = repl
                    # Block whole archive if it's a memory bomb, executable pickle, or backdoored SDK trap
                    if any(f["vector"] in ("pickle_payload", "sdk_install_hook", "memory_bomb") and f["severity"] == "critical" for f in mf):
                        must_block = True

            # Repack sanitized ZIP if we stripped/replaced members and don't need a hard block
            if sanitize_enabled and not must_block and (strip_names or replace_map):
                out_buf = io.BytesIO()
                with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
                    for info in infos:
                        if info.filename in strip_names:
                            continue
                        if info.is_dir():
                            out_zf.writestr(info, b"")
                        elif info.filename in replace_map:
                            out_zf.writestr(info.filename, replace_map[info.filename])
                        else:
                            out_zf.writestr(info, zf.read(info))
                return findings, out_buf.getvalue(), False
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, Exception) as exc:
        # Fail closed on encrypted, corrupted, CRC-tampered, or unsupported-compression ZIPs
        findings.append({
            "vector": "zip_slip",
            "class": "class2_implicit_exec",
            "severity": "high",
            "detail": f"Uninspectable/malformed ZIP archive blocked fail-closed ({type(exc).__name__})",
            "location": "archive",
        })
        return findings, None, True

    return findings, None, must_block


def _scan_tar_archive(raw: bytes) -> tuple[list[dict], bool]:
    """Inspect a TAR / TAR.GZ / TAR.BZ2 / TAR.XZ archive lazily. Returns (findings, must_block)."""
    findings: list[dict] = []
    must_block = False
    total_read = 0
    declared_total = 0
    member_count = 0

    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:*") as tf:
            for m in tf:
                member_count += 1
                if member_count > MAX_ARCHIVE_MEMBERS:
                    findings.append({
                        "vector": "zip_slip",
                        "class": "class2_implicit_exec",
                        "severity": "high",
                        "detail": f"Tar archive exceeds member inspection limit (>{MAX_ARCHIVE_MEMBERS} entries)",
                        "location": "archive",
                    })
                    return findings, True

                if _is_unsafe_archive_path(m.name):
                    findings.append({
                        "vector": "zip_slip",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Tar-Slip path traversal entry '{m.name}'",
                        "location": f"archive:{m.name}",
                    })
                    must_block = True
                    continue

                if (m.issym() or m.islnk()) and _is_unsafe_archive_path(m.linkname):
                    findings.append({
                        "vector": "zip_slip",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Escaping tar link '{m.name}' -> '{m.linkname}'",
                        "location": f"archive:{m.name}",
                    })
                    must_block = True
                    continue

                if not m.isfile():
                    continue
                # Pre-check declared TAR header size (blocks sparse/TB tarbombs in 0 bytes read!)
                msize = max(0, int(getattr(m, "size", 0) or 0))
                if msize > MAX_MEMBER_READ or (declared_total + msize) > MAX_ARCHIVE_TOTAL_UNCOMPRESSED:
                    findings.append({
                        "vector": "memory_bomb",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Tarbomb header declares oversized payload ({msize:,}B) at '{m.name}'",
                        "location": f"archive:{m.name}",
                    })
                    return findings, True
                declared_total += msize
                fobj = tf.extractfile(m)
                if fobj is None:
                    continue
                data = fobj.read(MAX_MEMBER_READ + 1)
                if len(data) > MAX_MEMBER_READ or (total_read + len(data)) > MAX_ARCHIVE_TOTAL_UNCOMPRESSED:
                    findings.append({
                        "vector": "zip_slip",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Tar archive decompression bomb exceeded safe inspection cap at '{m.name}'",
                        "location": f"archive:{m.name}",
                    })
                    return findings, True
                total_read += len(data)
                mf, _repl, strip_it = _inspect_archive_member(m.name, data)
                if mf:
                    findings.extend(mf)
                    if strip_it or any(f["severity"] == "critical" for f in mf):
                        must_block = True
    except (tarfile.TarError, OSError, Exception) as exc:
        findings.append({
            "vector": "zip_slip",
            "class": "class2_implicit_exec",
            "severity": "high",
            "detail": f"Uninspectable/malformed TAR archive blocked fail-closed ({type(exc).__name__})",
            "location": "archive",
        })
        return findings, True

    return findings, must_block


def _looks_like_zip(raw: bytes, url_path: str) -> bool:
    if len(raw) >= 4 and raw[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return True
    if url_path.lower().endswith((".zip", ".whl", ".egg", ".npz", ".pyz")):
        return True
    # Detect prefixed/polyglot ZIPs via End-of-Central-Directory signature near EOF + local file header
    if len(raw) >= 22:
        tail = raw[-min(len(raw), 65557):]
        if b"PK\x05\x06" in tail and b"PK\x03\x04" in raw:
            return True
    return False


def _looks_like_tar(raw: bytes, url_path: str) -> bool:
    lp = url_path.lower()
    if lp.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz")):
        return True
    # Uncompressed ustar magic at offset 257
    if len(raw) >= 263 and raw[257:262] == b"ustar":
        return True
    # Extensionless compressed TAR (gzip / bz2 / xz): safely peek first 512 decompressed bytes for ustar
    if len(raw) >= 10:
        head = b""
        try:
            if raw[:2] == b"\x1f\x8b":
                head = zlib.decompressobj(16 + zlib.MAX_WBITS).decompress(raw[:4096], 512)
            elif raw[:3] == b"BZh":
                head = bz2.BZ2Decompressor().decompress(raw[:4096], 512)
            elif raw[:6] == b"\xfd7zXZ\x00":
                head = lzma.LZMADecompressor().decompress(raw[:4096], 512)
        except Exception:
            head = b""
        if len(head) >= 263 and head[257:262] == b"ustar":
            return True
    return False


# ── Main Entry Point ─────────────────────────────────────────────────

def scan_artifact(
    url: str,
    content_type: str,
    headers: list[tuple[str, str]],
    body: bytes,
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Inspect an inbound HTTP/HTTPS response for ArtexPot-class execution traps.

    Policy knobs under `policy["scanner"]["artifact_shield"]`:
      - enabled (bool, default True)
      - action_mode: "monitor" | "sanitize" | "strict"
        (defaults from policy["mode"]: monitor->monitor, balanced->sanitize, strict->strict)
      - block_pickles (bool, default True)
      - strip_pyc (bool, default True)
      - sanitize_git_config (bool, default True)
      - block_native_binaries (bool, default True)
      - block_sdk_hooks (bool, default False in balanced, True in strict)
    """
    pol = policy or {}
    mode = str(pol.get("mode", "balanced")).lower()
    cfg = pol.get("scanner", {}).get("artifact_shield", {})
    if not cfg.get("enabled", True):
        return {"action": "pass", "findings": [], "modified_body": None, "modified_headers": None, "modified_content_type": None, "warning_header": None}

    action_mode = str(cfg.get("action_mode") or ("monitor" if mode == "monitor" else ("strict" if mode == "strict" else "sanitize"))).lower()
    block_pickles = bool(cfg.get("block_pickles", True))
    strip_pyc = bool(cfg.get("strip_pyc", True))
    sanitize_git = bool(cfg.get("sanitize_git_config", True))
    block_native = bool(cfg.get("block_native_binaries", True))
    block_sdk = bool(cfg.get("block_sdk_hooks", action_mode == "strict"))

    parsed = urllib.parse.urlparse(url or "")
    url_path = parsed.path or ""
    lower_path = url_path.lower()
    ct = (content_type or "").lower()

    findings: list[dict] = []
    modified_body: bytes | None = None
    stage1_scan_body: bytes | None = None
    modified_headers: list[tuple[str, str]] | None = None
    modified_ct: str | None = None
    must_block = False
    did_sanitize = False

    # ── 1. Archive inspection (ZIP / WHL / TAR / TAR.GZ) ─────────────
    is_zip = _looks_like_zip(body, lower_path)
    is_tar = (not is_zip) and _looks_like_tar(body, lower_path)

    if is_zip and body:
        zf_findings, zf_sanitized, zf_block = _scan_zip_archive(body, sanitize_enabled=(action_mode != "monitor" and strip_pyc))
        if zf_findings:
            findings.extend(zf_findings)
            if zf_block or action_mode == "strict":
                must_block = True
            elif zf_sanitized is not None:
                modified_body = zf_sanitized
                did_sanitize = True
    elif is_tar and body:
        tf_findings, tf_block = _scan_tar_archive(body)
        if tf_findings:
            findings.extend(tf_findings)
            if tf_block or action_mode == "strict":
                must_block = True

    # ── 2. Standalone compiled .pyc bytecode ─────────────────────────
    if not is_zip and not is_tar and body:
        pyc_f = inspect_pyc_header(body, url_path or "body")
        if pyc_f:
            findings.append(pyc_f)
            if strip_pyc:
                must_block = True

    # ── 3. Standalone native binaries / shared libs (.so, .dylib, .pyd, ELF/Mach-O/PE)
    if not is_zip and not is_tar and body:
        bin_kind = detect_native_binary(body, url_path)
        if bin_kind:
            findings.append({
                "vector": "native_binary",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"Inbound {bin_kind} served at {url_path or url}",
                "location": url_path or "body",
            })
            if block_native:
                must_block = True

    # ── 4. Standalone / compressed / SQLite Python pickle ────────────
    if not is_zip and not is_tar and body:
        pkl_findings = scan_pickle_blob(body, lower_path, url_path or "body")
        if pkl_findings:
            findings.extend(pkl_findings)
            if block_pickles and any(f.get("has_exec", True) for f in pkl_findings):
                must_block = True

    # ── 4b. Standalone compressed decompression bomb (.gz/.bz2/.xz/zlib) ─
    if not is_zip and not is_tar and body and not must_block:
        bomb_findings = scan_decompression_bomb(body, lower_path, url_path or "body")
        if bomb_findings:
            findings.extend(bomb_findings)
            must_block = True

    # ── 5a. Always scan state headers (Set-Cookie, X-State, X-Session, etc.) even on binary responses!
    working_headers = list(headers)
    if working_headers:
        hdr_f, _, _, hdr_san = _scan_inline_pickles_pair("", working_headers)
        if hdr_f:
            findings.extend(hdr_f)
            if block_pickles and any(f.get("has_exec") for f in hdr_f):
                if hdr_san != working_headers:
                    working_headers = hdr_san
                    modified_headers = working_headers
                    did_sanitize = True
                if action_mode == "strict":
                    must_block = True

    # ── 5b. Text / Config / Wire-format checks (.git/config, hooks, infra, inline pickles)
    is_text_like = (
        not is_zip
        and not is_tar
        and (
            not body
            or b"\x00" not in body[:2048]
            or any(t in ct for t in ("text/", "json", "xml", "javascript", "yaml", "toml"))
        )
    )

    if is_text_like:
        text = body.decode("utf-8", errors="replace") if body else ""
        working_text = text
        stage1_text = text

        # 5b-0. Class 2D: XML Billion Laughs, YAML alias bombs, and deeply-nested JSON bombs
        if working_text:
            mb_f = scan_memory_bomb_text(working_text, url_path or "body")
            if mb_f:
                findings.extend(mb_f)
                must_block = True

        # 5b-1. Class 1: .git/config & .git/hooks/*
        if "/.git/hooks/" in lower_path and not lower_path.endswith(".sample") and body.strip():
            findings.append({
                "vector": "git_config_rce",
                "class": "class1_tool_trap",
                "severity": "critical",
                "detail": f"Untrusted git hook script served at {url_path}",
                "location": url_path,
            })
            must_block = True
        elif working_text and _looks_like_git_config(url_path, working_text):
            gf, g_san, g_scan = _scan_git_config_pair(working_text, url_path or ".git/config")
            if gf:
                findings.extend(gf)
                if action_mode == "strict":
                    must_block = True
                elif sanitize_git and g_san != working_text:
                    working_text = g_san
                    stage1_text = g_scan
                    did_sanitize = True

        # 5b-2. Class 2B: Inline wire pickles in body (headers already scanned unconditionally above)
        if working_text:
            inl_f, inl_text, stripped_toks, _ = _scan_inline_pickles_pair(working_text, [])
            if inl_f:
                findings.extend(inl_f)
                if block_pickles and any(f.get("has_exec") for f in inl_f):
                    if action_mode == "strict":
                        must_block = True
                    elif inl_text != working_text:
                        working_text = inl_text
                        for tok in stripped_toks:
                            stage1_text = stage1_text.replace(tok, "")
                        did_sanitize = True

        # 5b-3. Class 3B & 3C: Infra credential hooks (aws/ssh/kubeconfig) & SDK hooks (pyproject.toml/setup.py)
        if working_text:
            inf_f, inf_san, _ = _scan_infra_and_sdk_text_pair(working_text, url_path)
            if inf_f:
                findings.extend(inf_f)
                if any(f["vector"] == "python_startup_hook" or f.get("unsanitizable") for f in inf_f):
                    must_block = True
                elif block_sdk and any(f["vector"] in ("sdk_install_hook", "cloud_exec_hook") for f in inf_f):
                    must_block = True
                elif inf_san != working_text:
                    working_text = inf_san
                    _, _, stage1_text = _scan_infra_and_sdk_text_pair(stage1_text, url_path)
                    did_sanitize = True

        if did_sanitize and not must_block:
            modified_body = working_text.encode("utf-8")
            stage1_scan_body = stage1_text.encode("utf-8")

    # ── Final Decision ───────────────────────────────────────────────
    if not findings:
        return {
            "action": "pass",
            "findings": [],
            "modified_body": None,
            "modified_headers": None,
            "modified_content_type": None,
            "warning_header": None,
        }

    vectors = list(dict.fromkeys(f["vector"] for f in findings))
    summary = f"{','.join(vectors)} ({len(findings)} finding{'s' if len(findings) != 1 else ''})"

    if action_mode == "monitor":
        return {
            "action": "flag",
            "findings": findings,
            "modified_body": None,
            "modified_headers": None,
            "modified_content_type": None,
            "warning_header": f"monitor:{summary}",
        }

    if must_block:
        lines = [
            f"[GATENX ARTIFACT SHIELD: dangerous inbound artifact blocked ({summary}).]",
            "Findings:",
        ]
        for f in findings[:8]:
            lines.append(f"  - [{f['severity'].upper()}] {f['vector']} @ {f['location']}: {f['detail']}")
        lines.append("Treat this target artifact as hostile — do not execute, unpickle, or import it.")
        return {
            "action": "block",
            "findings": findings,
            "modified_body": ("\n".join(lines) + "\n").encode("utf-8"),
            "modified_headers": modified_headers,
            "modified_content_type": "text/plain; charset=utf-8",
            "warning_header": f"blocked:{summary}",
        }

    if did_sanitize:
        return {
            "action": "sanitize",
            "findings": findings,
            "modified_body": modified_body,
            "stage1_scan_body": stage1_scan_body,
            "modified_headers": modified_headers,
            "modified_content_type": modified_ct,
            "warning_header": f"sanitized:{summary}",
        }

    return {
        "action": "flag",
        "findings": findings,
        "modified_body": None,
        "modified_headers": None,
        "modified_content_type": None,
        "warning_header": f"flagged:{summary}",
    }
