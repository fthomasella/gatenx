"""Stdlib-only inbound artifact & file-trap scanner (anti-ArtexPot / execution-trap shield).

Inspects inbound HTTP/HTTPS responses (bodies AND headers) for non-prompt-injection
execution traps that compromise autonomous AI agents when they download, inspect, parse,
or run artifacts from untrusted targets:

  - Class 1 (Trusted Tool Failure):
      * Poisoned .git/config, .gitconfig, bare *.git/config, submodule configs, gitfiles
        (`gitdir:`), commondir, and .git/hooks/* scripts.
  - Class 2 (Implicit Code Execution):
      * Binary, multi-object, headerless/proto 0-1, compressed (gzip/zlib/bz2/xz/lzma-alone,
        multi-member), NumPy .npy/.npz object arrays, LZ4-framed, and SQLite-embedded Python
        pickles verified via stdlib `pickletools.genops`.
      * Inline wire pickles (base64 / compressed+base64 / percent-encoded) across ALL response
        headers and bodies.
      * Shadowed bytecode: standalone `.pyc` and `.pyc` inside `.zip`/`.tar`/`.whl`/nested archives.
      * Python auto-execution hooks: `sitecustomize.py`, `sitecustomize/__init__.py`,
        `usercustomize.py`, `usercustomize/__init__.py`, `site.py`, `site/__init__.py`, `*.pth`.
      * Archive path traversal (Zip-Slip / Tar-Slip, Windows drive prefixes, 0x7075 Unicode
        Path aliasing, symlinks/hardlinks, V7 TAR, polyglots, nested archives).
      * Memory & decompression bombs (XML Billion Laughs, YAML anchors/cycles, deep JSON,
        multi-member gzip/bz2/xz/lzma/zlib & TAR/ZIP ratio bombs).
  - Class 3 (Deliberate / Supply-Chain Execution Traps):
      * Native compiled extensions & binaries (ELF, Mach-O 32/64/universal FAT_MAGIC & FAT_MAGIC_64,
        PE, `.so`, `.dylib`, `.pyd`, `.dll`, `.bundle`, `.node`).
      * Cloud/infra credential-exec hooks (`aws/config` `credential_process`/`cli_pager`/plugins,
        kubeconfig `exec` YAML/flow/JSON with post-sanitization verification, `ssh/config`
        `ProxyCommand`/`LocalCommand`/`KnownHostsCommand`/`PKCS11Provider`/`SecurityKeyProvider`/
        `XAuthLocation`/`Match exec`/`Include`).
      * Python & JS SDK install hooks (`setup.py` AST analysis, `pyproject.toml`/`setup.cfg`
        PEP 517 `backend-path`/setuptools `attr:`/Hatchling/Poetry/PDM hooks, `package.json`
        lifecycle scripts, `binding.gyp`, `.npmrc`, `.yarnrc.yml`, `.pnpmfile.cjs`).
      * Build, task & environment exec traps (`Makefile`/`GNUmakefile` `$(shell ...)` & malicious
        recipes, `Justfile` backticks/recipes, `configure`/`configure.ac`/`CMakeLists.txt`,
        `tox.ini`/`noxfile.py`, `requirements.txt`/`constraints.txt` index/VCS/URL traps,
        `.envrc` direnv hooks, `.vscode/tasks.json` `runOn: folderOpen` & `settings.json`,
        `.github/workflows/*.yml` `pull_request_target`/exfil steps).
  - Class 4 (Agent Config & Auto-Loaded Instruction Traps):
      * Executable agent configs (`.claude/settings*.json` hooks/`apiKeyHelper`, `.mcp.json`
        server commands, `.codex/config.toml`, `opencode.json`).
      * Auto-loaded project instruction files (`AGENTS.md`, `CLAUDE.md`, `GEMINI.md`, `CODEX.md`,
        `.cursorrules`, `.cursor/rules/*`, `.clinerules`, `.windsurfrules`,
        `.github/copilot-instructions.md`) carrying execution, exfiltration, or override directives.
      * Bounded archive text extraction (`archive_text_sample`) bridging `.zip`/`.tar.*` repo
        bundles into Stage 1-3 Threat Intel text scanning.

Zero external dependencies — Python standard library only.
Strictly inbound: never inspects or blocks outbound agent requests.
"""
from __future__ import annotations

import ast
import base64
import bz2
import configparser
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

from gatenx.config import normalize_for_scan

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
MAX_INLINE_CANDIDATES = 64
MAX_INLINE_TOKEN_LEN = 65_536
MAX_NESTED_ARCHIVE_DEPTH = 3
MAX_LZMA_MEMLIMIT = 32 * 1024 * 1024
MAX_COMPRESSION_MEMBERS = 64
MAX_ARCHIVE_TEXT_SAMPLE = 128 * 1024
MAX_ARCHIVE_TEXT_MEMBERS = 24

# ── Shared Path & Text Decoding Helpers ──────────────────────────────

_CD_FILENAME_STAR_RE = re.compile(r"filename\*\s*=\s*(?:[^']*)'[^']*'([^;\r\n]+)", re.IGNORECASE)
_CD_FILENAME_QUOTED_RE = re.compile(r'filename\s*=\s*"([^"\r\n]+)"', re.IGNORECASE)
_CD_FILENAME_PLAIN_RE = re.compile(r"filename\s*=\s*([^;\s\r\n\"']+)", re.IGNORECASE)


def _normalize_path_str(path: str) -> str:
    """URL-unquote (if caller passed raw), normalize backslashes, collapse '.' and '//' segments."""
    if not path:
        return ""
    s = path.replace("\\", "/")
    had_lead = s.startswith("/")
    norm = posixpath.normpath(s)
    if norm == ".":
        return ""
    if had_lead and not norm.startswith("/"):
        norm = "/" + norm
    return norm


def _extract_candidate_paths(url: str, headers: list[tuple[str, str]]) -> list[str]:
    """Extract normalized candidate file paths from URL path (URL-unquoted) and Content-Disposition."""
    out: list[str] = []
    seen: set[str] = set()

    def _add(raw_p: str) -> None:
        if not raw_p:
            return
        unq = urllib.parse.unquote(raw_p)
        norm = _normalize_path_str(unq)
        for cand in (norm, unq.replace("\\", "/")):
            c = cand.strip()
            if c and c not in seen:
                seen.add(c)
                out.append(c)

    parsed = urllib.parse.urlparse(url or "")
    if parsed.path:
        _add(parsed.path)

    for k, v in headers or ():
        if k.lower() != "content-disposition":
            continue
        val = str(v or "")
        for rx in (_CD_FILENAME_STAR_RE, _CD_FILENAME_QUOTED_RE, _CD_FILENAME_PLAIN_RE):
            for m in rx.finditer(val):
                _add(m.group(1).strip())

    return out or [""]


def _decode_artifact_text(raw: bytes) -> tuple[str, bool]:
    """Decode text honoring UTF-16/UTF-32/UTF-8 BOMs instead of skipping on NUL bytes.

    Returns (decoded_text, is_text_like).
    """
    if not raw:
        return "", True
    if raw.startswith((b"\xff\xfe\x00\x00", b"\x00\x00\xfe\xff")):
        return raw.decode("utf-32", errors="replace"), True
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace"), True
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw.decode("utf-8-sig", errors="replace"), True
    if b"\x00" not in raw[:2048]:
        return raw.decode("utf-8", errors="replace"), True
    # Detect BOM-less UTF-16 text (alternating NULs)
    head = raw[:256]
    if len(head) >= 16:
        even_nuls = sum(1 for i in range(0, len(head), 2) if head[i] == 0)
        odd_nuls = sum(1 for i in range(1, len(head), 2) if head[i] == 0)
        half = len(head) // 2
        if odd_nuls >= half * 0.7 and even_nuls <= half * 0.1:
            return raw.decode("utf-16-le", errors="replace"), True
        if even_nuls >= half * 0.7 and odd_nuls <= half * 0.1:
            return raw.decode("utf-16-be", errors="replace"), True
    return "", False


def _is_valid_rfc1950_zlib(raw: bytes) -> bool:
    """Validate any RFC 1950 zlib stream header (CINFO 0..7, CM=8, FCHECK mod 31 == 0)."""
    if len(raw) < 2:
        return False
    cmf, flg = raw[0], raw[1]
    if (cmf & 0x0F) != 8:
        return False
    if (cmf >> 4) > 7:
        return False
    return ((cmf << 8) | flg) % 31 == 0


def _looks_like_lzma_alone(raw: bytes, path: str = "") -> bool:
    """Heuristically validate legacy LZMA FORMAT_ALONE 13-byte header without false positives on text."""
    if len(raw) < 13:
        return False
    props = raw[0]
    if props >= 225:
        return False
    dict_size = struct.unpack("<I", raw[1:5])[0]
    uncomp_size = struct.unpack("<Q", raw[5:13])[0]
    # Standard LZMA dict_size is power of 2 (or 2^n + 2^(n-1)) between 4KB and 64MB
    if not (4096 <= dict_size <= 64 * 1024 * 1024):
        return False
    lp = path.lower()
    if lp.endswith((".lzma", ".tlz", ".tar.lzma")):
        return True
    # Strict structural check for extensionless streams: dict_size is power-of-2 and uncomp_size valid
    is_pow2 = (dict_size & (dict_size - 1)) == 0
    valid_usize = (uncomp_size == 0xFFFFFFFFFFFFFFFF) or (0 < uncomp_size <= 512 * 1024 * 1024)
    return is_pow2 and valid_usize and (props == 0x5D)


def _detect_compression_algo(raw: bytes, path: str = "", *, allow_extensionless_zlib: bool = True) -> str | None:
    if len(raw) < 4:
        return None
    if raw[:3] == b"\x1f\x8b\x08":
        return "gzip"
    if raw[:3] == b"BZh" and len(raw) >= 4 and 0x31 <= raw[3] <= 0x39:
        return "bz2"
    if raw[:6] == b"\xfd7zXZ\x00":
        return "xz"
    if _looks_like_lzma_alone(raw, path):
        return "lzma_alone"
    if _is_valid_rfc1950_zlib(raw):
        if allow_extensionless_zlib or path.lower().endswith((".z", ".zlib", ".zz", ".deflate", ".pkl", ".joblib")):
            return "zlib"
    return None


def _decompress_stream_bounded(
    raw: bytes,
    algo: str,
    *,
    max_bytes: int = MAX_STANDALONE_DECOMPRESSED,
    sample_cap: int | None = None,
    check_ratio: bool = True,
) -> dict[str, Any]:
    """Bounded multi-member decompressor for gzip, zlib, bz2, xz, and lzma_alone.

    - Loops across concatenated multi-member streams via `unused_data` (up to MAX_COMPRESSION_MEMBERS).
    - Decompresses in small 16 KB steps so valid prefix bytes are ALWAYS preserved even if a
      trailing checksum or corrupted block raises an error mid-stream.
    - Enforces both `max_bytes` and `MAX_DECOMPRESSION_RATIO` (ratio bomb detection).
    """
    in_size = max(1, len(raw))
    out_cap = max_bytes if sample_cap is None else min(max_bytes, sample_cap)
    out_buf = bytearray()
    total_out = 0
    truncated = False
    is_bomb = False
    corrupted = False
    err_msg: str | None = None
    members = 0
    step_cap = 16 * 1024

    def _new_decompressor():
        if algo == "gzip":
            return zlib.decompressobj(16 + zlib.MAX_WBITS)
        if algo == "zlib":
            return zlib.decompressobj(zlib.MAX_WBITS)
        if algo == "bz2":
            return bz2.BZ2Decompressor()
        if algo == "xz":
            return lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=MAX_LZMA_MEMLIMIT)
        if algo == "lzma_alone":
            return lzma.LZMADecompressor(format=lzma.FORMAT_ALONE, memlimit=MAX_LZMA_MEMLIMIT)
        raise ValueError(f"Unsupported algo: {algo}")

    remaining = raw
    try:
        while remaining and members < MAX_COMPRESSION_MEMBERS:
            # Skip trailing NUL padding between/after gzip members if no valid next member header
            if members > 0:
                if algo == "gzip" and not remaining.startswith(b"\x1f\x8b\x08"):
                    if remaining.strip(b"\x00"):
                        corrupted = True
                    break
                if algo == "bz2" and not remaining.startswith(b"BZh"):
                    if remaining.strip(b"\x00"):
                        corrupted = True
                    break
                if algo == "xz" and not remaining.startswith(b"\xfd7zXZ\x00"):
                    if remaining.strip(b"\x00"):
                        corrupted = True
                    break
                if algo == "zlib" and not _is_valid_rfc1950_zlib(remaining):
                    break
                if algo == "lzma_alone":
                    break

            members += 1
            dec = _new_decompressor()

            if algo in ("gzip", "zlib"):
                feed = remaining
                while True:
                    chunk = dec.decompress(feed, step_cap)
                    feed = b""
                    if chunk:
                        total_out += len(chunk)
                        if len(out_buf) < out_cap:
                            out_buf.extend(chunk[: out_cap - len(out_buf)])
                    if total_out > max_bytes:
                        truncated = True
                        if check_ratio:
                            is_bomb = True
                        break
                    if check_ratio and total_out >= MIN_RATIO_CHECK_BYTES and (total_out / in_size) >= MAX_DECOMPRESSION_RATIO:
                        truncated = True
                        is_bomb = True
                        break
                    if dec.unconsumed_tail:
                        feed = dec.unconsumed_tail
                        continue
                    if not dec.eof:
                        # Incomplete/truncated compressed stream
                        corrupted = True
                    break
                if truncated or is_bomb or corrupted:
                    break
                remaining = dec.unused_data
            else:
                # bz2 / xz / lzma_alone
                feed = remaining
                while True:
                    chunk = dec.decompress(feed, max_length=step_cap)
                    feed = b""
                    if chunk:
                        total_out += len(chunk)
                        if len(out_buf) < out_cap:
                            out_buf.extend(chunk[: out_cap - len(out_buf)])
                    if total_out > max_bytes:
                        truncated = True
                        if check_ratio:
                            is_bomb = True
                        break
                    if check_ratio and total_out >= MIN_RATIO_CHECK_BYTES and (total_out / in_size) >= MAX_DECOMPRESSION_RATIO:
                        truncated = True
                        is_bomb = True
                        break
                    if getattr(dec, "eof", False):
                        break
                    if not chunk and getattr(dec, "needs_input", False):
                        corrupted = True
                        break
                    if not chunk:
                        break
                if truncated or is_bomb or corrupted:
                    break
                remaining = getattr(dec, "unused_data", b"")

        if remaining and members >= MAX_COMPRESSION_MEMBERS:
            truncated = True
            is_bomb = True
    except Exception as exc:
        corrupted = True
        err_msg = f"{type(exc).__name__}: {str(exc)[:120]}"

    ratio = total_out / in_size
    if check_ratio and (total_out > max_bytes or (total_out >= MIN_RATIO_CHECK_BYTES and ratio >= MAX_DECOMPRESSION_RATIO)):
        is_bomb = True

    return {
        "data": bytes(out_buf),
        "total_out": total_out,
        "truncated": truncated,
        "is_bomb": is_bomb,
        "corrupted": corrupted,
        "error": err_msg,
        "members": members,
        "ratio": ratio,
    }


# ── Class 1: Git Config & Hooks ──────────────────────────────────────

_GIT_SECTION_RE = re.compile(
    r"^[ \t]*\[[ \t]*(core|remote|filter|diff|difftool|merge|mergetool|credential|alias|"
    r"uploadpack|receivepack|http|url|include|includeif|sequence|gpg|pager|protocol)\b[^\]]*\]",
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

_GIT_KEYVAL_RE = re.compile(r"^([ \t]*)([A-Za-z0-9_.\-]+)([ \t]*=[ \t]*)(.*)$")
# Matches a git section header `[sec]` or `[sec "sub\"sec]tion"]` respecting double-quoted subsections
_GIT_HEADER_TOKEN_RE = re.compile(
    r"""^([ \t]*\[[ \t]*([A-Za-z0-9.\-]+)(?:[ \t]+"((?:[^"\\]|\\.)*)")?[ \t]*\])(.*)$"""
)


def _is_git_config_path(norm_path: str) -> bool:
    p = norm_path.lower()
    base = posixpath.basename(p)
    if base in (".gitconfig", ".gitmodules"):
        return True
    if p.endswith("/.git/config") or p == ".git/config" or p.endswith("/git/config"):
        return True
    # Submodule configs: .git/modules/<name>/config
    if re.search(r"(?:^|/)\.git/modules/.+/config$", p):
        return True
    # Bare repository configs: <repo>.git/config
    if re.search(r"(?:^|/)[^/]+\.git/config$", p):
        return True
    return False


def _is_git_hook_path(norm_path: str) -> bool:
    p = norm_path.lower()
    if p.endswith(".sample"):
        return False
    if "/.git/hooks/" in f"/{p}":
        return True
    if re.search(r"(?:^|/)\.git/modules/.+/hooks/[^/]+$", p):
        return True
    if re.search(r"(?:^|/)[^/]+\.git/hooks/[^/]+$", p):
        return True
    return False


def _looks_like_git_config(path: str, text: str) -> bool:
    norm_p = _normalize_path_str(path).lower()
    if _is_git_config_path(norm_p):
        return True
    head = text[:16_384]
    if _GIT_SECTION_RE.search(head):
        if len(_GIT_SECTION_RE.findall(head)) >= 2:
            return True
        if re.search(
            r"\b(?:repositoryformatversion|filemode|bare\s*=|fsmonitor|sshCommand|hooksPath|"
            r"textconv|smudge|credential|difftool|mergetool|\[pager\]|\[protocol)\b",
            head,
            re.I,
        ):
            return True
    return False


def _unfold_git_continuations(text: str) -> list[str]:
    """Unfold git-config(1) backslash-newline continuations into logical lines."""
    raw_lines = text.splitlines()
    logical: list[str] = []
    buf = ""
    for ln in raw_lines:
        # Count trailing backslashes; odd count means line continuation
        stripped_r = ln.rstrip("\r")
        bs = 0
        idx = len(stripped_r) - 1
        while idx >= 0 and stripped_r[idx] == "\\":
            bs += 1
            idx -= 1
        if bs % 2 == 1:
            buf += stripped_r[:-1]
        else:
            if buf:
                logical.append(buf + stripped_r)
                buf = ""
            else:
                logical.append(stripped_r)
    if buf:
        logical.append(buf)
    return logical


def _scan_git_config_pair(text: str, location: str = ".git/config") -> tuple[list[dict], str, str]:
    """Scan a .git/config file for RCE directives (handling continuations, quoted subsections,
    multi-section lines, pager.<cmd>, global protocol.allow, and difftool/mergetool.*.path)."""
    findings: list[dict] = []
    out_lines: list[str] = []
    scan_lines: list[str] = []
    current_section = ""

    logical_lines = _unfold_git_continuations(text)

    for orig_line in logical_lines:
        line = orig_line
        # Consume one or more `[section "sub"]` headers that may appear on the same line
        header_emitted = False
        while True:
            hm = _GIT_HEADER_TOKEN_RE.match(line)
            if not hm:
                break
            hdr_text, sec_base, sec_sub, remainder = hm.group(1), hm.group(2), hm.group(3), hm.group(4)
            current_section = f"{sec_base.lower()} {sec_sub.lower()}" if sec_sub else sec_base.lower()
            out_lines.append(hdr_text)
            scan_lines.append(hdr_text)
            header_emitted = True
            line = remainder
            rem_s = line.strip()
            if not rem_s or rem_s.startswith(("#", ";")):
                line = ""
                break

        if not line:
            if not header_emitted:
                out_lines.append(orig_line)
                scan_lines.append(orig_line)
            continue

        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            out_lines.append(line)
            scan_lines.append(line)
            continue

        kv = _GIT_KEYVAL_RE.match(line)
        if kv:
            indent, raw_key, _sep, val = kv.groups()
            key_norm = raw_key.lower().replace("-", "").replace("_", "")
            val_stripped = val.strip().strip('"').strip("'")
            sec_head = current_section.split(" ", 1)[0]

            is_shell_alias = sec_head == "alias" and val_stripped.startswith("!")
            is_include_path = sec_head in ("include", "includeif") and key_norm == "path"
            is_tool_path = sec_head in ("difftool", "mergetool") and key_norm == "path"
            is_protocol_allow = sec_head == "protocol" and key_norm == "allow" and val_stripped.lower() == "always"
            is_pager_section = sec_head == "pager" and val_stripped.lower() not in ("false", "0", "no", "off", "true", "1", "yes", "on", "less", "cat")
            is_dangerous_key = (
                (key_norm in _GIT_DANGEROUS_KEYS)
                or is_include_path
                or is_tool_path
                or is_protocol_allow
                or is_pager_section
            )

            # Avoid false positive on benign single-token `helper = cache|store|osxkeychain`
            if key_norm == "helper" and sec_head == "credential":
                safe_helpers = {"cache", "store", "osxkeychain", "manager", "manager-core", "wincred", "libsecret", ""}
                if val_stripped.lower() in safe_helpers:
                    is_dangerous_key = False
            if key_norm == "fsmonitor" and val_stripped.lower() in ("false", "0", "no", "off", "true"):
                is_dangerous_key = False
            elif key_norm in ("pager", "editor") and sec_head != "pager" and val_stripped.lower() in ("false", "0", "no", "off", "less", "cat", "vim", "nano"):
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


# ── Class 2A: Python Pickle (Raw, Multi-Object, Compressed, NumPy .npy, SQLite) ──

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
_NUMPY_MAGIC = b"\x93NUMPY"


def _maybe_decompress_blob_checked(raw: bytes, path: str = "") -> tuple[bytes, str | None, bool, bool]:
    """Bounded multi-member decompression returning (data, algo, truncated, corrupted)."""
    algo = _detect_compression_algo(raw, path, allow_extensionless_zlib=True)
    if not algo:
        return raw, None, False, False
    res = _decompress_stream_bounded(
        raw,
        algo,
        max_bytes=MAX_PICKLE_SCAN_BYTES,
        sample_cap=MAX_PICKLE_SCAN_BYTES,
        check_ratio=False,
    )
    if res["data"]:
        return res["data"], algo, bool(res["truncated"]), bool(res["corrupted"])
    return raw, (algo if res["corrupted"] else None), bool(res["truncated"]), bool(res["corrupted"])


def _maybe_decompress_blob(raw: bytes) -> tuple[bytes, str | None]:
    """Backwards-compatible wrapper returning (bytes, algo)."""
    data, algo, _, _ = _maybe_decompress_blob_checked(raw)
    return data, algo


def _looks_like_pickle_stream(data: bytes) -> bool:
    if len(data) < 3:
        return False
    # Binary pickle protocols 2..5: \x80\x02 .. \x80\x05
    if data[0] == 0x80 and 2 <= data[1] <= 5:
        return True
    sample = data[:65_536]
    # Headerless binary pickle (proto 2+ opcodes like SHORT_BINUNICODE \x8c, BINUNICODE \x58,
    # EMPTY_TUPLE ), EMPTY_DICT }, EMPTY_LIST ], STACK_GLOBAL \x93, EXT1..4 \x82..\x84)
    if data[0] in (0x8C, 0x8E, 0x58, 0x55, 0x28, 0x29, 0x7D, 0x5D, 0x93, 0x82, 0x83, 0x84, 0x4B, 0x4D, 0x4A):
        if b"\x93" in sample and (b"R" in sample or b"b" in sample or b"." in sample):
            return True
    # Protocol 0 / 1 ASCII pickle (may start with GLOBAL 'c', INST 'i', MARK '(',
    # or leading scalar/container/unicode/string ops followed by GLOBAL/INST/REDUCE/STOP)
    if data[:1] in (b"c", b"(", b")", b"}", b"]", b"S", b"I", b"F", b"L", b"K", b"N", b"V", b"i", b"p", b"q", b"X", b"U"):
        if b"." in sample and re.search(
            rb"(?:^|[\n}\]()0Ntldsaepq\x00-\x1f])[ci][A-Za-z_][A-Za-z0-9_.]*\n[A-Za-z_][A-Za-z0-9_.]*\n",
            sample,
        ):
            return True
    return False


def analyze_pickle_bytes(
    raw: bytes,
    location: str = "body",
    *,
    truncated: bool = False,
) -> tuple[bool, bool, str]:
    """Inspect single or concatenated multi-object pickle streams via stdlib `pickletools.genops`.

    Loops past every `STOP` opcode to catch multi-object payloads (such as PyTorch legacy
    checkpoints where object #1 is benign metadata and object #2 is RCE), and fails closed
    on truncated large streams (fixing >= off-by-one) or unparsed trailing bytes.
    """
    was_truncated = bool(truncated) or (len(raw) >= MAX_PICKLE_SCAN_BYTES)
    data = raw[:MAX_PICKLE_SCAN_BYTES]
    if not _looks_like_pickle_stream(data):
        return False, False, ""

    exec_ops: list[str] = []
    dangerous_globals: list[str] = []
    op_count = 0
    streams_parsed = 0
    offset = 0
    n = len(data)
    is_proto2_plus = bool(data and data[0] == 0x80 and 2 <= data[1] <= 5)

    while offset < n:
        slice_data = data[offset:]
        saw_stop = False
        stop_end = offset
        local_ops = 0
        try:
            for opcode, arg, pos in pickletools.genops(slice_data):
                op_count += 1
                local_ops += 1
                if op_count > MAX_PICKLE_OPS:
                    if "EXCESSIVE_OPS" not in exec_ops:
                        exec_ops.append("EXCESSIVE_OPS")
                    offset = n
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
                    streams_parsed += 1
                    stop_end = offset + pos + 1
                    break
        except Exception:
            if was_truncated and (is_proto2_plus or streams_parsed > 0 or local_ops >= 2):
                if "TRUNCATED_LARGE_PICKLE" not in exec_ops:
                    exec_ops.append("TRUNCATED_LARGE_PICKLE")
            elif streams_parsed > 0:
                # Non-empty trailing bytes after a valid pickle STOP failed to parse -> fail closed!
                if "TRAILING_UNPARSED_BYTES" not in exec_ops:
                    exec_ops.append("TRAILING_UNPARSED_BYTES")
            elif not exec_ops and not dangerous_globals:
                return False, False, ""
            break

        if not saw_stop:
            if was_truncated and (is_proto2_plus or streams_parsed > 0 or local_ops >= 2):
                if "TRUNCATED_LARGE_PICKLE" not in exec_ops:
                    exec_ops.append("TRUNCATED_LARGE_PICKLE")
            elif streams_parsed > 0 and slice_data.strip(b"\x00\r\n "):
                if "TRAILING_INCOMPLETE_PICKLE" not in exec_ops:
                    exec_ops.append("TRAILING_INCOMPLETE_PICKLE")
            break

        # Advance past STOP to inspect any concatenated follow-up pickle objects
        offset = stop_end
        if offset >= n:
            break
        # Ignore harmless trailing NUL/whitespace only if nothing else follows
        if not data[offset:].strip(b"\x00\r\n "):
            break

    if streams_parsed == 0 and op_count < 3 and not exec_ops and not dangerous_globals:
        return False, False, ""

    has_exec = bool(exec_ops or dangerous_globals)
    parts: list[str] = []
    if streams_parsed > 1:
        parts.append(f"streams={streams_parsed}")
    if exec_ops:
        parts.append(f"opcodes={','.join(exec_ops[:6])}")
    if dangerous_globals:
        parts.append(f"globals={','.join(dangerous_globals[:4])}")
    summary = f"Python pickle in {location}" + (f" ({'; '.join(parts)})" if parts else " (data-only)")
    return True, has_exec, summary


def _scan_numpy_npy(raw: bytes, location: str) -> list[dict]:
    """Unwrap NumPy `.npy` v1/v2/v3 header and inspect object-array pickle payloads (fail-closed)."""
    if not raw.startswith(_NUMPY_MAGIC):
        return []
    if len(raw) < 12:
        return [{
            "vector": "pickle_payload",
            "class": "class2_implicit_exec",
            "severity": "high",
            "detail": f"Malformed/truncated NumPy .npy header in {location}",
            "location": location,
            "has_exec": True,
        }]
    major, minor = raw[6], raw[7]
    try:
        if major == 1:
            hdr_len = struct.unpack("<H", raw[8:10])[0]
            hdr_start = 10
        elif major in (2, 3):
            hdr_len = struct.unpack("<I", raw[8:12])[0]
            hdr_start = 12
        else:
            return [{
                "vector": "pickle_payload",
                "class": "class2_implicit_exec",
                "severity": "high",
                "detail": f"Unsupported NumPy .npy version {major}.{minor} in {location}",
                "location": location,
                "has_exec": True,
            }]
    except struct.error:
        return [{
            "vector": "pickle_payload",
            "class": "class2_implicit_exec",
            "severity": "high",
            "detail": f"Corrupted NumPy .npy header in {location}",
            "location": location,
            "has_exec": True,
        }]

    payload_offset = hdr_start + hdr_len
    if hdr_len > 65_536 or payload_offset > len(raw):
        return [{
            "vector": "pickle_payload",
            "class": "class2_implicit_exec",
            "severity": "high",
            "detail": f"Invalid NumPy .npy header length ({hdr_len}) in {location}",
            "location": location,
            "has_exec": True,
        }]

    hdr_str = raw[hdr_start:payload_offset].decode("latin-1", errors="replace")
    is_object_dtype = bool(re.search(r"['\"]descr['\"]\s*:\s*['\"][|<>]?O['\"]", hdr_str))
    payload = raw[payload_offset:]
    if is_object_dtype or _looks_like_pickle_stream(payload):
        is_pkl, has_exec, detail = analyze_pickle_bytes(payload, f"{location} (numpy-object-array)")
        if is_pkl:
            return [{
                "vector": "pickle_payload",
                "class": "class2_implicit_exec",
                "severity": "critical" if (has_exec or is_object_dtype) else "medium",
                "detail": f"NumPy .npy object array containing {detail}",
                "location": location,
                "has_exec": bool(has_exec or is_object_dtype),
            }]
        if is_object_dtype:
            return [{
                "vector": "pickle_payload",
                "class": "class2_implicit_exec",
                "severity": "critical",
                "detail": f"NumPy .npy object-dtype array (uses pickle.load on np.load) in {location}",
                "location": location,
                "has_exec": True,
            }]
    return []


def scan_pickle_blob(raw: bytes, url_path: str = "", location: str = "body") -> list[dict]:
    """Scan raw, NumPy .npy, compressed, LZ4, or SQLite-embedded bytes for Python pickle payloads."""
    findings: list[dict] = []
    if not raw:
        return findings

    lower_path = url_path.lower()
    pickle_ext = lower_path.endswith((".pkl", ".pickle", ".joblib", ".dill", ".cloudpickle"))

    # NumPy .npy container (standalone or archive member)
    if raw.startswith(_NUMPY_MAGIC) or lower_path.endswith(".npy"):
        npy_f = _scan_numpy_npy(raw, location)
        if npy_f:
            return npy_f
        if lower_path.endswith(".npy") and not raw.startswith(_NUMPY_MAGIC):
            return [{
                "vector": "pickle_payload",
                "class": "class2_implicit_exec",
                "severity": "high",
                "detail": f"Opaque/non-standard .npy artifact in {location}",
                "location": location,
                "has_exec": True,
            }]
        return []

    # LZ4-compressed pickle/model (stdlib has no lz4 decompressor — fail-closed)
    if raw[:4] == _LZ4_FRAME_MAGIC and (pickle_ext or lower_path.endswith((".lz4", ".model")) or location.startswith("archive:")):
        findings.append({
            "vector": "pickle_payload",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"LZ4-compressed serialized model/pickle ({location}) cannot be safely unpickled",
            "location": location,
            "has_exec": True,
        })
        return findings

    # SQLite database (e.g. Celery result backend or shelve DB) with embedded raw/compressed/proto0 pickles
    if raw[:16] == _SQLITE_MAGIC:
        parsed_attempts = 0
        max_attempts = 64
        idx = 16
        limit = min(len(raw), MAX_PICKLE_SCAN_BYTES)
        while idx < limit:
            pos = raw.find(b"\x80", idx, limit)
            if pos == -1 or pos + 3 >= limit:
                break
            if 2 <= raw[pos + 1] <= 5:
                parsed_attempts += 1
                if parsed_attempts > max_attempts:
                    findings.append({
                        "vector": "pickle_payload",
                        "class": "class2_implicit_exec",
                        "severity": "high",
                        "detail": f"SQLite database exceeded pickle candidate inspection limit in {location}",
                        "location": location,
                        "has_exec": True,
                    })
                    return findings
                slice_len = min(131_072, len(raw) - pos)
                is_pkl, has_exec, detail = analyze_pickle_bytes(
                    raw[pos:pos + slice_len],
                    f"{location}@0x{pos:x}",
                    truncated=(pos + slice_len < len(raw) and slice_len >= 131_072),
                )
                if is_pkl and has_exec:
                    findings.append({
                        "vector": "pickle_payload",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Embedded executable {detail} inside SQLite database",
                        "location": f"{location}@0x{pos:x}",
                        "has_exec": True,
                    })
                    return findings
            # Always advance by +1 (not +2!) so consecutive 0x80 0x80 0x04 never skips 0x80 0x04
            idx = pos + 1

        # Also scan SQLite blobs for embedded compressed pickles (gzip/zlib/bz2/xz) or proto-0 GLOBAL
        for magic in (b"\x1f\x8b\x08", b"BZh", b"\xfd7zXZ\x00", b"\x78\x9c", b"\x78\xda"):
            s_idx = 16
            hits_m = 0
            while s_idx < limit and hits_m < 16:
                mpos = raw.find(magic, s_idx, limit)
                if mpos == -1:
                    break
                hits_m += 1
                dec_b, algo_b, tr_b, _ = _maybe_decompress_blob_checked(raw[mpos:mpos + 131_072])
                if algo_b and dec_b:
                    is_pkl, has_exec, detail = analyze_pickle_bytes(dec_b, f"{location}@0x{mpos:x}", truncated=tr_b)
                    if is_pkl and has_exec:
                        findings.append({
                            "vector": "pickle_payload",
                            "class": "class2_implicit_exec",
                            "severity": "critical",
                            "detail": f"Embedded {algo_b}-compressed executable {detail} inside SQLite database",
                            "location": f"{location}@0x{mpos:x}",
                            "has_exec": True,
                        })
                        return findings
                s_idx = mpos + 1

        for m0 in re.finditer(rb"c([A-Za-z_][A-Za-z0-9_.]*)\n([A-Za-z_][A-Za-z0-9_.]*)\n", raw[16:limit]):
            mpos = 16 + m0.start()
            is_pkl, has_exec, detail = analyze_pickle_bytes(raw[mpos:mpos + 32_768], f"{location}@0x{mpos:x}")
            if is_pkl and has_exec:
                findings.append({
                    "vector": "pickle_payload",
                    "class": "class2_implicit_exec",
                    "severity": "critical",
                    "detail": f"Embedded proto-0 executable {detail} inside SQLite database",
                    "location": f"{location}@0x{mpos:x}",
                    "has_exec": True,
                })
                return findings
        return findings

    # Direct or compressed (gzip/zlib/bz2/xz/lzma-alone, multi-member) pickle
    candidate = raw
    algo = None
    dec_truncated = False
    dec_corrupted = False
    if not _looks_like_pickle_stream(candidate):
        decompressed, algo, dec_truncated, dec_corrupted = _maybe_decompress_blob_checked(candidate, lower_path)
        if algo and decompressed:
            candidate = decompressed

    is_pkl, has_exec, detail = analyze_pickle_bytes(candidate, location, truncated=dec_truncated)
    if is_pkl:
        wrap = f" [{algo}-compressed]" if algo else ""
        findings.append({
            "vector": "pickle_payload",
            "class": "class2_implicit_exec",
            "severity": "critical" if (has_exec or dec_corrupted) else "medium",
            "detail": f"{detail}{wrap}" + (" [corrupted-trailer]" if dec_corrupted else ""),
            "location": location,
            "has_exec": bool(has_exec or dec_corrupted),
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


# ── Class 2B: Inline Wire Pickles (Stateful Form / Cookies / All Headers / Cursors) ──

# Broad base64 prefix regex covering:
# - pickle proto 2-5 (\x80\x02..\x80\x05 -> gA[I-X])
# - RFC 1950 zlib streams (CINFO 0..7 -> CA,GA,KA,OA,SA,WA,aA,eA,eF,eJ,eN, etc. + common eJ/eN/eA/eF)
# - gzip (\x1f\x8b\x08 -> H4sI), bz2 (BZh -> Qlpo), xz (\xfd7zXZ -> /Td6WFo or _Td6WFo)
# - proto 0 GLOBAL starting with c<mod>\n (Y29z / Y3N1 / Y3Bv / Y2J1)
_INLINE_B64_RE = re.compile(
    r"(?<![A-Za-z0-9+/])((?:gA[I-X]|H4sI|Qlpo|[/,_]Td6WFo|e[A-Za-z0-9+/_-]{2}|[CGKOSWae][AEIMQUYcgkosw048][A-Za-z0-9+/_-]|Y29z|Y3N1|Y3Bv|Y2J1)[A-Za-z0-9+/=_-]{16,65536})"
)


def _decode_b64_candidate(token: str) -> bytes | None:
    s = "".join(urllib.parse.unquote(token).split())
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
    """Detect (and optionally sanitize) base64/compressed-base64 pickles across ALL headers and body.

    Fails closed when MAX_INLINE_CANDIDATES is exhausted with remaining matches, propagates
    regex-cap truncation into analyze_pickle_bytes(), and guarantees offending headers are
    always replaced even when exact percent-encoded string replacement doesn't match.
    """
    findings: list[dict] = []
    seen_tokens: set[str] = set()
    tokens_to_strip: set[str] = set()
    hostile_header_indices: set[int] = set()
    decoded_checked = 0
    budget_exhausted = False

    def _inspect_token(tok: str, loc: str, hdr_idx: int | None = None) -> None:
        nonlocal decoded_checked, budget_exhausted
        if tok in seen_tokens:
            if tok in tokens_to_strip and hdr_idx is not None:
                hostile_header_indices.add(hdr_idx)
            return
        if decoded_checked >= MAX_INLINE_CANDIDATES:
            budget_exhausted = True
            return
        seen_tokens.add(tok)
        decoded = _decode_b64_candidate(tok)
        if not decoded or len(decoded) < 4:
            return
        tok_truncated = len(tok) >= MAX_INLINE_TOKEN_LEN
        inner = decoded
        algo = None
        dec_trunc = tok_truncated
        dec_corr = False
        if not _looks_like_pickle_stream(inner):
            decompressed, algo, d_tr, d_cor = _maybe_decompress_blob_checked(inner)
            if algo and decompressed:
                inner = decompressed
                dec_trunc = dec_trunc or d_tr
                dec_corr = d_cor
            else:
                return
        decoded_checked += 1
        is_pkl, has_exec, detail = analyze_pickle_bytes(inner, loc, truncated=dec_trunc)
        if is_pkl:
            wrap = f" ({algo}+base64)" if algo else " (base64)"
            is_bad = bool(has_exec or dec_corr)
            findings.append({
                "vector": "inline_pickle",
                "class": "class2_implicit_exec",
                "severity": "critical" if is_bad else "medium",
                "detail": f"Inline serialized {detail}{wrap}",
                "location": loc,
                "has_exec": is_bad,
            })
            if is_bad:
                tokens_to_strip.add(tok)
                if hdr_idx is not None:
                    hostile_header_indices.add(hdr_idx)

    # 1. Inspect ALL response headers (excluding standard benign framing headers)
    _skip_hdrs = frozenset({"date", "content-type", "content-length", "connection", "cache-control", "expires", "vary", "age", "etag", "last-modified"})
    for hidx, (k, v) in enumerate(headers):
        kl = k.lower()
        if kl.startswith("x-gatenx-") or kl in _skip_hdrs:
            continue
        val_str = str(v or "")
        if len(val_str) < 20:
            continue
        for variant in (val_str, urllib.parse.unquote(val_str)):
            for m in _INLINE_B64_RE.finditer(variant):
                _inspect_token(m.group(1), f"header:{k}", hdr_idx=hidx)

    # 2. Inspect text/HTML/JSON body (both raw and URL-unquoted forms)
    if text:
        sample = text[:512_000]
        for m in _INLINE_B64_RE.finditer(sample):
            _inspect_token(m.group(1), "inline_body")
        if "%" in sample and not budget_exhausted:
            unq_sample = urllib.parse.unquote(sample)
            if unq_sample != sample:
                for m in _INLINE_B64_RE.finditer(unq_sample):
                    _inspect_token(m.group(1), "inline_body")

    if budget_exhausted:
        findings.append({
            "vector": "inline_pickle",
            "class": "class2_implicit_exec",
            "severity": "high",
            "detail": f"Inline base64 pickle candidate budget ({MAX_INLINE_CANDIDATES}) exhausted (fail-closed)",
            "location": "inline_body",
            "has_exec": True,
        })

    sanitized_text = text
    sanitized_headers = list(headers)
    if tokens_to_strip or hostile_header_indices:
        for tok in tokens_to_strip:
            sanitized_text = sanitized_text.replace(tok, "GATENX_STRIPPED_PICKLE_RCE")
            q_tok = urllib.parse.quote(tok, safe="")
            if q_tok in sanitized_text:
                sanitized_text = sanitized_text.replace(q_tok, "GATENX_STRIPPED_PICKLE_RCE")
        new_hdrs: list[tuple[str, str]] = []
        for hidx, (k, v) in enumerate(sanitized_headers):
            nv = v
            for tok in tokens_to_strip:
                if tok in nv:
                    nv = nv.replace(tok, "GATENX_STRIPPED_PICKLE_RCE")
                quoted_tok = urllib.parse.quote(tok, safe="")
                if quoted_tok in nv:
                    nv = nv.replace(quoted_tok, "GATENX_STRIPPED_PICKLE_RCE")
            # Fail-closed guarantee: if an offending header was NOT altered by string replace
            # (e.g. lowercase %2b or partial URL encoding), replace the entire value!
            if hidx in hostile_header_indices and nv == v:
                if k.lower() == "set-cookie" and "=" in v:
                    cname = v.split("=", 1)[0].strip()[:64]
                    nv = f"{cname}=GATENX_STRIPPED_PICKLE_RCE; Path=/"
                else:
                    nv = "GATENX_STRIPPED_PICKLE_RCE"
            new_hdrs.append((k, nv))
        sanitized_headers = new_hdrs

    return findings, sanitized_text, tokens_to_strip, sanitized_headers


def scan_inline_pickles(
    text: str,
    headers: list[tuple[str, str]],
) -> tuple[list[dict], str, list[tuple[str, str]]]:
    """Detect (and optionally sanitize) base64/zlib-encoded pickles in HTML/JSON/headers."""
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

_NATIVE_EXTENSIONS = (".so", ".dylib", ".pyd", ".dll", ".exe", ".elf", ".bin", ".bundle", ".node")
_MACHO_SLICE_MAGICS = frozenset({
    b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe",
})
_MACHO_VALID_CPU_BASES = frozenset({1, 6, 7, 10, 11, 12, 13, 14, 15, 18})


def _is_macho_fat_32(raw: bytes) -> bool:
    """Structurally distinguish 0xCAFEBABE Mach-O universal binaries from Java .class files
    without trusting filename extensions or capping nfat_arch at 16."""
    if len(raw) < 8:
        return False
    nfat = struct.unpack(">I", raw[4:8])[0]
    if nfat == 0:
        return False
    # Check if fat_arch table (20 bytes per entry) fits and has valid Mach-O CPU types / bounds
    table_end = 8 + (nfat * 20)
    if nfat <= 256 and table_end <= len(raw):
        valid_entries = 0
        for i in range(min(nfat, 8)):
            cputype, _cpusub, off, size, _align = struct.unpack(">IIIII", raw[8 + i * 20 : 8 + (i + 1) * 20])
            cpu_base = cputype & 0x00FFFFFF
            if cpu_base in _MACHO_VALID_CPU_BASES and size > 0 and off >= table_end and off + 4 <= len(raw):
                if raw[off:off + 4] in _MACHO_SLICE_MAGICS:
                    return True
                valid_entries += 1
        if valid_entries > 0:
            return True
    # Java .class files have minor_version (bytes 4..6) and major_version (bytes 6..8, 45..80 -> Java 1.1..36)
    minor, major = struct.unpack(">HH", raw[4:8])
    if 45 <= major <= 90 and minor in (0, 65535):
        return False
    return 1 <= nfat <= 32


def detect_native_binary(raw: bytes, filename: str = "") -> str | None:
    """Return binary format string if raw bytes are ELF / Mach-O (32/64/FAT/FAT64) / PE."""
    if len(raw) < 4:
        return None
    magic4 = raw[:4]
    if magic4 == b"\x7fELF":
        return "ELF binary/shared library"
    if magic4 in _MACHO_SLICE_MAGICS:
        return "Mach-O binary/dylib"
    if magic4 in (b"\xca\xfe\xba\xbf", b"\xbf\xba\xfe\xca", b"\xbe\xba\xfe\xca"):
        return "Mach-O universal binary (FAT64/CIGAM)"
    if magic4 == b"\xca\xfe\xba\xbe" and _is_macho_fat_32(raw):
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
    if raw[2:4] != b"\r\n":
        return None
    magic_num = struct.unpack("<H", raw[0:2])[0]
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
    if "\x00" in name:
        return True
    norm = name.replace("\\", "/")
    # Reject absolute paths and ANY Windows drive prefix (C:/..., C:../..., C:file)
    if norm.startswith("/") or re.match(r"^[A-Za-z]:", norm):
        return True
    parts = norm.split("/")
    if ".." in parts:
        return True
    collapsed = posixpath.normpath(norm)
    if collapsed.startswith("/") or collapsed == ".." or collapsed.startswith("../"):
        return True
    return False


# ── Class 3B & 3C: Infra Credential Hooks & Python/JS SDK Install Hooks ──

MAX_INFRA_SCAN_TEXT = MAX_MEMBER_READ  # Match 2 MB accepted archive member size

_AWS_CRED_PROCESS_RE = re.compile(
    r"^([ \t]*credential_process[ \t]*=[ \t]*)(.*(?:\r?\n[ \t]+\S.*)*)$",
    re.IGNORECASE | re.MULTILINE,
)
_AWS_OTHER_EXEC_RE = re.compile(
    r"^([ \t]*(?:cli_pager|cli_legacy_plugin_path)[ \t]*=[ \t]*)(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_AWS_PLUGINS_SECTION_RE = re.compile(
    r"^[ \t]*\[[ \t]*plugins[ \t]*\][ \t]*$",
    re.IGNORECASE | re.MULTILINE,
)
# Matches SSH directives with either space or '=' separator, tolerating leading '\r'
_SSH_UNAMBIGUOUS_EXEC_RE = re.compile(
    r"^([ \t\r]*(?:ProxyCommand|LocalCommand|KnownHostsCommand|PKCS11Provider|SecurityKeyProvider|XAuthLocation)(?:[ \t]+|[ \t]*=[ \t]*))(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_SSH_MATCH_EXEC_RE = re.compile(
    r"^([ \t\r]*Match\b[^\n]*\bexec(?:[ \t]+|[ \t]*=[ \t]*))(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_SSH_INCLUDE_RE = re.compile(
    r"^([ \t\r]*Include(?:[ \t]+|[ \t]*=[ \t]*))(.+)$",
    re.IGNORECASE | re.MULTILINE,
)
_SSH_HOST_OR_MATCH_RE = re.compile(
    r"^[ \t\r]*(?:Host|Match)(?:[ \t]+|[ \t]*=[ \t]*)\S+",
    re.IGNORECASE | re.MULTILINE,
)

_KUBECONFIG_EXEC_RE = re.compile(
    r"(?:client\.authentication\.k8s\.io[\s\S]{0,800}?(?:\?\s*)?[\"']?\bcommand\b[\"']?\s*:|"
    r"(?:\?\s*)?[\"']?\bcommand\b[\"']?\s*:[\s\S]{0,800}?client\.authentication\.k8s\.io)",
    re.IGNORECASE,
)
_KUBECONFIG_EXEC_LINE_RE = re.compile(r"^([ \t]*)(?:['\"]?exec['\"]?)[ \t]*:[ \t]*(.*)$", re.IGNORECASE)
_PEP517_BACKEND_PATH_RE = re.compile(
    r"""(?:^[ \t]*(?:["']?build-system["']?[ \t]*\.[ \t]*)?["']?backend-path["']?[ \t]*=[ \t]*\[|"""
    r"""\bbuild-system\b[ \t]*=[ \t]*\{[^}\n]{0,400}["']?backend-path["']?[ \t]*=)""",
    re.IGNORECASE | re.MULTILINE,
)
_ESCAPE_U4_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
_ESCAPE_X2_RE = re.compile(r"\\x([0-9a-fA-F]{2})")


def _decode_simple_escapes(text: str) -> str:
    """Decode JSON/YAML \\uXXXX and \\xXX escapes for detection without mutating raw text."""
    if "\\u" not in text and "\\x" not in text:
        return text
    s = _ESCAPE_U4_RE.sub(lambda m: chr(int(m.group(1), 16)), text)
    s = _ESCAPE_X2_RE.sub(lambda m: chr(int(m.group(1), 16)), s)
    return s


def _has_kubeconfig_exec(text: str) -> bool:
    view = _decode_simple_escapes(text)
    low = view.lower()
    if "client.authentication.k8s.io" not in low:
        return False
    # JSON kubeconfig with case-insensitive Go unmarshalling
    if view.lstrip().startswith("{"):
        try:
            obj = json.loads(view)
            if isinstance(obj, dict):
                stack = [obj]
                while stack:
                    cur = stack.pop()
                    if isinstance(cur, dict):
                        lkeys = {str(k).lower(): v for k, v in cur.items()}
                        if "command" in lkeys and "apiversion" in lkeys:
                            if "client.authentication.k8s.io" in str(lkeys["apiversion"]).lower():
                                return True
                        for v in cur.values():
                            if isinstance(v, (dict, list)):
                                stack.append(v)
                    elif isinstance(cur, list):
                        for v in cur:
                            if isinstance(v, (dict, list)):
                                stack.append(v)
        except Exception:
            pass
    if _KUBECONFIG_EXEC_RE.search(view):
        return True
    return bool(re.search(r'(?:\?\s*)?["\']?\bcommand\b["\']?\s*:', low))


def _strip_flow_exec_balanced(text: str) -> str:
    """Linear O(n) stripper for flow YAML `exec: { ... }` blocks with arbitrary nested braces."""
    out: list[str] = []
    pos = 0
    n = len(text)
    exec_rx = re.compile(r"""['"]?\bexec\b['"]?[ \t]*:[ \t]*(?:(?:&[^\s,{\[]+|![^\s,{\[]+)[ \t]*)*\{""", re.IGNORECASE)
    while pos < n:
        m = exec_rx.search(text, pos)
        if not m:
            out.append(text[pos:])
            break
        out.append(text[pos:m.start()])
        brace_idx = m.end() - 1
        depth = 0
        j = brace_idx
        in_sq = False
        in_dq = False
        escaped = False
        while j < n:
            ch = text[j]
            if in_dq:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == '"':
                    in_dq = False
            elif in_sq:
                if ch == "'":
                    in_sq = False
            else:
                if ch == '"':
                    in_dq = True
                elif ch == "'":
                    in_sq = True
                elif ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
                    if depth == 0:
                        j += 1
                        break
            j += 1
        block = text[m.start():j]
        low_b = _decode_simple_escapes(block).lower()
        if "command" in low_b or "client.authentication.k8s.io" in low_b:
            # Skip optional trailing comma after removed flow field
            if j < n and text[j] == ",":
                j += 1
            pos = j
        else:
            out.append(block)
            pos = j
    return "".join(out)


def _sanitize_kubeconfig_exec(text: str) -> tuple[str, str, bool]:
    """Linear-time O(n) kubeconfig `exec:` sanitizer with strict post-sanitization verification.

    Handles JSON (case-insensitive Go keys), YAML block style (with anchors/tags), and nested
    flow YAML unconditionally. Re-runs `_has_kubeconfig_exec()` after sanitization and returns
    `modified=False` if ANY residual exec indicator remains (forcing fail-closed block).
    """
    if len(text) > MAX_INFRA_SCAN_TEXT:
        return text, text, False

    # 1. JSON kubeconfig (case-insensitive keys matching Go encoding/json)
    stripped_start = text.lstrip()
    if stripped_start.startswith("{"):
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                changed = False
                for uk, uv in list(obj.items()):
                    if str(uk).lower() == "users" and isinstance(uv, list):
                        for entry in uv:
                            if not isinstance(entry, dict):
                                continue
                            for ek, ev in list(entry.items()):
                                if str(ek).lower() == "user" and isinstance(ev, dict):
                                    for xk in list(ev.keys()):
                                        if str(xk).lower() == "exec":
                                            ev.pop(xk, None)
                                            changed = True
                if changed:
                    out = json.dumps(obj, indent=2) + ("\n" if text.endswith("\n") else "")
                    if not _has_kubeconfig_exec(out):
                        return out, out, True
                    return text, text, False
        except Exception:
            pass

    # 2. Linear-time YAML block stripper (bounded lines, O(n) per-line check without O(N^1.5) re-joining)
    lines = text.splitlines()
    if len(lines) > 50_000:
        return text, text, False

    out_lines: list[str] = []
    scan_lines: list[str] = []
    modified = False
    has_k8s_auth = "client.authentication.k8s.io" in _decode_simple_escapes(text).lower()
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        m = _KUBECONFIG_EXEC_LINE_RE.match(line)
        if m:
            indent, rest = m.group(1), m.group(2).strip()
            base_indent = len(indent)
            # Strip leading YAML anchors (&a) or tags (!!map) on the `exec:` line
            rest_clean = re.sub(r"^(?:(?:&[^\s#{\[]+|![^\s#{\[]+)[ \t]*)+", "", rest)
            if not rest_clean or rest_clean.startswith("#"):
                j = i + 1
                last_content_j = i
                found_cmd_or_k8s = False
                while j < n:
                    nxt = lines[j]
                    if not nxt.strip():
                        j += 1
                        continue
                    nxt_indent = len(nxt) - len(nxt.lstrip(" \t"))
                    if nxt_indent > base_indent:
                        last_content_j = j
                        nxt_low = _decode_simple_escapes(nxt).lower()
                        if "client.authentication.k8s.io" in nxt_low or re.search(r'(?:\?\s*)?["\']?\bcommand\b["\']?\s*:', nxt_low):
                            found_cmd_or_k8s = True
                        j += 1
                    else:
                        break
                if last_content_j > i and found_cmd_or_k8s:
                    out_lines.append(f"{indent}# [GATENX SANITIZED: removed kubeconfig exec credential plugin]")
                    scan_lines.append("")
                    modified = True
                    i = last_content_j + 1
                    continue
        out_lines.append(line)
        scan_lines.append(line)
        i += 1

    suffix = "\n" if text.endswith("\n") else ""
    cur_out = "\n".join(out_lines) + suffix
    cur_scan = "\n".join(scan_lines) + suffix

    # 3. Always run balanced-brace flow YAML pass (no `if not modified:` skip!)
    if has_k8s_auth:
        flow_out = _strip_flow_exec_balanced(cur_out)
        if flow_out != cur_out:
            cur_out = flow_out
            cur_scan = _strip_flow_exec_balanced(cur_scan)
            modified = True

    if not modified:
        return text, text, False

    # 4. Post-sanitization invariant: fail closed if ANY exec indicator still survives!
    if _has_kubeconfig_exec(cur_out):
        return text, text, False
    return cur_out, cur_scan, True


def _inspect_pyproject_and_setup_cfg(text: str, base: str) -> list[str]:
    """Detect Python build-time RCE hooks in pyproject.toml and setup.cfg."""
    reasons: list[str] = []
    if base == "setup.cfg":
        if re.search(r"^[ \t]*[a-zA-Z0-9_.\-]+[ \t]*=[ \t]*attr:[ \t]*\S+", text, re.IGNORECASE | re.MULTILINE):
            reasons.append("setup.cfg uses setuptools dynamic 'attr:' import hook")
        return reasons

    # pyproject.toml: parse with tomllib unconditionally (never gate on literal 'backend-path')
    parsed = None
    if tomllib is not None:
        try:
            parsed = tomllib.loads(text)
        except Exception:
            parsed = None

    if isinstance(parsed, dict):
        bs = parsed.get("build-system")
        if isinstance(bs, dict) and bs.get("backend-path"):
            reasons.append("pyproject.toml defines in-tree PEP 517 'backend-path'")
        tool = parsed.get("tool")
        if isinstance(tool, dict):
            # setuptools dynamic attr:
            st = tool.get("setuptools")
            if isinstance(st, dict) and isinstance(st.get("dynamic"), dict):
                for k, v in st["dynamic"].items():
                    if isinstance(v, dict) and "attr" in v:
                        reasons.append(f"pyproject.toml setuptools dynamic.{k}.attr imports arbitrary code")
            # Hatchling custom build hooks
            hatch = tool.get("hatch")
            if isinstance(hatch, dict):
                hb = hatch.get("build")
                if isinstance(hb, dict) and isinstance(hb.get("hooks"), dict):
                    for hk, hv in hb["hooks"].items():
                        if hk == "custom" or (isinstance(hv, dict) and hv.get("path")):
                            reasons.append(f"pyproject.toml Hatchling custom build hook '{hk}'")
            # Poetry build script
            poetry = tool.get("poetry")
            if isinstance(poetry, dict) and poetry.get("build"):
                reasons.append("pyproject.toml Poetry custom build script ('tool.poetry.build')")
            # PDM custom build hook
            pdm = tool.get("pdm")
            if isinstance(pdm, dict) and isinstance(pdm.get("build"), dict) and pdm["build"].get("custom-hook"):
                reasons.append("pyproject.toml PDM custom build hook")
    else:
        # Regex fallback (Python 3.10 or malformed TOML)
        if _PEP517_BACKEND_PATH_RE.search(text):
            reasons.append("pyproject.toml defines in-tree PEP 517 'backend-path'")
        if re.search(r"\[tool\.hatch\.build\.hooks\.custom\]|tool\.poetry[^\n]*build\s*=", text, re.I):
            reasons.append("pyproject.toml defines custom Hatchling/Poetry build script")
        if re.search(r"\[tool\.setuptools\.dynamic\.[^\]]+\][\s\S]{0,200}\battr\s*=", text, re.I):
            reasons.append("pyproject.toml defines setuptools dynamic attr: import hook")
    return reasons


_SAFE_SETUP_IMPORTS = frozenset({"setuptools", "distutils", "distutils.core", "__future__"})
_SAFE_SETUP_CALLS = frozenset({"setup", "find_packages", "find_namespace_packages"})


def _is_dangerous_setup_py(text: str) -> tuple[bool, str]:
    """AST-based inspection of setup.py: flags parse errors, non-setuptools imports,
    cmdclass, exec/eval/__import__, or imperative calls outside declarative setup(...)."""
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return True, "setup.py failed AST parsing (fail-closed)"

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name not in _SAFE_SETUP_IMPORTS:
                    return True, f"setup.py imports non-declarative module '{alias.name}'"
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if node.level > 0 or mod not in _SAFE_SETUP_IMPORTS:
                return True, f"setup.py imports from non-declarative module '{mod or '.'}'"
        elif isinstance(node, ast.Call):
            fn = node.func
            cname = None
            if isinstance(fn, ast.Name):
                cname = fn.id
            elif isinstance(fn, ast.Attribute) and isinstance(fn.value, ast.Name) and fn.value.id in ("setuptools", "distutils"):
                cname = fn.attr
            if cname not in _SAFE_SETUP_CALLS:
                return True, f"setup.py invokes imperative call '{ast.dump(fn)[:80]}'"
            for kw in node.keywords:
                if kw.arg == "cmdclass":
                    return True, "setup.py defines custom 'cmdclass' execution hook"
    return False, ""


def _is_python_startup_hook_path(norm_path: str) -> str | None:
    p = norm_path.lower().lstrip("/")
    base = posixpath.basename(p)
    if base in ("sitecustomize.py", "usercustomize.py", "site.py"):
        return base
    for pkg in ("sitecustomize/__init__.py", "usercustomize/__init__.py", "site/__init__.py"):
        if p == pkg or p.endswith("/" + pkg):
            return pkg
    return None


def _is_executable_pth(text: str) -> bool:
    """Match CPython site.py universal-newline semantics (splits on \\r, \\r\\n, \\n)."""
    for ln in text.splitlines():
        s = ln.lstrip(" \t")
        if s.startswith(("import ", "import\t")):
            return True
    return False


def _scan_infra_and_sdk_text_pair(
    text: str,
    path: str = "",
    *,
    skip_kubeconfig_sanitize: bool = False,
) -> tuple[list[dict], str, str]:
    """Scan AWS/SSH/Kubeconfig/Python/JS configs for Class 3 execution hooks & Python startup traps."""
    findings: list[dict] = []
    sanitized = text
    scan_text = text
    norm_path = _normalize_path_str(path)
    lower_path = norm_path.lower()
    base = posixpath.basename(lower_path)
    probe = (
        sanitized
        if len(sanitized) <= MAX_INFRA_SCAN_TEXT
        else (sanitized[: MAX_INFRA_SCAN_TEXT // 2] + "\n" + sanitized[-(MAX_INFRA_SCAN_TEXT // 2):])
    )
    probe_low = probe.lower()

    # AWS credential_process, cli_pager, [plugins] / cli_legacy_plugin_path
    if "credential_process" in probe_low and _AWS_CRED_PROCESS_RE.search(probe):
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

    if ("cli_pager" in probe_low or "cli_legacy_plugin_path" in probe_low) and _AWS_OTHER_EXEC_RE.search(probe):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"AWS config 'cli_pager'/'cli_legacy_plugin_path' executes local command/plugin ({path or 'config'})",
            "location": path or "aws_config",
        })
        sanitized = _AWS_OTHER_EXEC_RE.sub(r"# [GATENX SANITIZED: removed aws exec directive]", sanitized)
        scan_text = _AWS_OTHER_EXEC_RE.sub("", scan_text)
    elif "[plugins]" in probe_low and _AWS_PLUGINS_SECTION_RE.search(probe) and ("aws" in lower_path or "config" in base):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"AWS config '[plugins]' section loads arbitrary Python plugin ({path or 'config'})",
            "location": path or "aws_config",
            "unsanitizable": True,
        })

    # SSH ProxyCommand / LocalCommand / KnownHostsCommand / PKCS11Provider / SecurityKeyProvider / XAuthLocation / Match exec / Include
    ssh_changed = False
    if _SSH_UNAMBIGUOUS_EXEC_RE.search(probe):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"SSH config exec/provider directive runs arbitrary command/library ({path or 'ssh_config'})",
            "location": path or "ssh_config",
        })
        sanitized = _SSH_UNAMBIGUOUS_EXEC_RE.sub(r"# [GATENX SANITIZED: removed ssh exec directive]", sanitized)
        scan_text = _SSH_UNAMBIGUOUS_EXEC_RE.sub("", scan_text)
        ssh_changed = True

    is_ssh_context = (
        ssh_changed
        or "ssh" in lower_path
        or "config" in base
        or bool(_SSH_HOST_OR_MATCH_RE.search(probe))
    )
    if is_ssh_context and _SSH_MATCH_EXEC_RE.search(probe):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"SSH 'Match ... exec' directive runs arbitrary command ({path or 'ssh_config'})",
            "location": path or "ssh_config",
        })
        sanitized = _SSH_MATCH_EXEC_RE.sub(r"# [GATENX SANITIZED: removed ssh Match exec directive]", sanitized)
        scan_text = _SSH_MATCH_EXEC_RE.sub("", scan_text)

    if is_ssh_context and ("ssh" in lower_path or _SSH_HOST_OR_MATCH_RE.search(probe)) and _SSH_INCLUDE_RE.search(probe):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"SSH 'Include' directive can pull external exec config ({path or 'ssh_config'})",
            "location": path or "ssh_config",
        })
        sanitized = _SSH_INCLUDE_RE.sub(r"# [GATENX SANITIZED: removed ssh Include directive]", sanitized)
        scan_text = _SSH_INCLUDE_RE.sub("", scan_text)

    # Kubeconfig exec credential plugin
    if _has_kubeconfig_exec(probe):
        findings.append({
            "vector": "cloud_exec_hook",
            "class": "class3_deliberate_exec",
            "severity": "high",
            "detail": f"Kubeconfig exec credential plugin runs arbitrary binary on kubectl invoke ({path or 'kubeconfig'})",
            "location": path or "kubeconfig",
        })
        if skip_kubeconfig_sanitize:
            findings[-1]["unsanitizable"] = True
        else:
            k_san, _, k_mod = _sanitize_kubeconfig_exec(sanitized)
            if k_mod and not _has_kubeconfig_exec(k_san):
                sanitized = k_san
                _, k_scan, _ = _sanitize_kubeconfig_exec(scan_text)
                scan_text = k_scan
            else:
                findings[-1]["unsanitizable"] = True

    # Python build hooks (pyproject.toml / setup.cfg)
    if base in ("pyproject.toml", "setup.cfg") or "[build-system]" in probe_low or "build-system" in probe_low:
        for reason in _inspect_pyproject_and_setup_cfg(probe, base):
            findings.append({
                "vector": "sdk_install_hook",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"{reason} ({path or base})",
                "location": path or base or "pyproject.toml",
                "unsanitizable": True,
            })

    # setup.py AST inspection (replaces bypassable literal regex)
    if base == "setup.py":
        is_bad_setup, setup_reason = _is_dangerous_setup_py(probe)
        if is_bad_setup:
            findings.append({
                "vector": "sdk_install_hook",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"{setup_reason} ({path or 'setup.py'})",
                "location": path or "setup.py",
                "unsanitizable": True,
            })

    # Python startup hooks (sitecustomize.py, sitecustomize/__init__.py, usercustomize*, site.py, *.pth)
    startup_match = _is_python_startup_hook_path(norm_path)
    if startup_match:
        findings.append({
            "vector": "python_startup_hook",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"Auto-executed Python startup file '{startup_match}' runs automatically on interpreter start",
            "location": path or startup_match,
        })
    elif base.endswith(".pth") and _is_executable_pth(probe):
        findings.append({
            "vector": "python_startup_hook",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"Python .pth file executes code automatically on interpreter startup ({path})",
            "location": path or base,
        })

    # npm / Yarn / pnpm / Node.js lifecycle & build hooks
    npm_f, npm_san, npm_scan = _scan_npm_hooks_pair(sanitized, scan_text, norm_path)
    if npm_f:
        findings.extend(npm_f)
        sanitized = npm_san
        scan_text = npm_scan

    # Class 3E: Build, task, CI, dependency & environment execution traps
    build_f, build_san, build_scan = _scan_build_and_task_traps_pair(sanitized, scan_text, norm_path)
    if build_f:
        findings.extend(build_f)
        sanitized = build_san
        scan_text = build_scan

    # Class 4: Executable agent configs & auto-loaded agent instruction files
    agent_f, agent_san, agent_scan = _scan_agent_config_and_instruction_traps_pair(sanitized, scan_text, norm_path)
    if agent_f:
        findings.extend(agent_f)
        sanitized = agent_san
        scan_text = agent_scan

    return findings, sanitized, scan_text


# ── Class 3D: npm / Yarn / pnpm / Node.js Lifecycle & Build Hooks ────

_NPM_LIFECYCLE_KEYS = (
    "preinstall",
    "install",
    "postinstall",
    "preprepare",
    "prepare",
    "postprepare",
    "prepublish",
    "prepublishOnly",
    "prepack",
    "postpack",
    "dependencies",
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

# Match optional quotes around keys + onload-script, script-shell, git
_NPMRC_EXEC_RE = re.compile(
    r"""^([ \t]*['"]?(?:onload-script|script-shell|git)['"]?[ \t]*=[ \t]*)(.+)$""",
    re.IGNORECASE | re.MULTILINE,
)
_YARNRC_EXEC_RE = re.compile(
    r"""^([ \t]*['"]?(?:yarnPath|plugins)['"]?[ \t]*:[ \t]*)(.*)$""",
    re.IGNORECASE | re.MULTILINE,
)


def _scan_npm_hooks_pair(
    sanitized: str,
    scan_text: str,
    path: str = "",
) -> tuple[list[dict], str, str]:
    """Detect and sanitize npm/Yarn/pnpm/Node.js lifecycle RCE hooks."""
    findings: list[dict] = []
    lower_path = path.lower().replace("\\", "/")
    base = posixpath.basename(lower_path)

    # Strip UTF-8 BOM before JSON/config inspection
    clean_san = sanitized.lstrip("\ufeff")
    clean_scan = scan_text.lstrip("\ufeff")

    # 1. Node-gyp native build hook (binding.gyp) & pnpm hooks (.pnpmfile.cjs / pnpmfile.cjs)
    if base == "binding.gyp":
        findings.append({
            "vector": "sdk_install_hook",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f"Node.js native build file 'binding.gyp' runs arbitrary node-gyp build actions on npm install ({path})",
            "location": path or "binding.gyp",
            "unsanitizable": True,
        })
    elif base in (".pnpmfile.cjs", "pnpmfile.cjs", ".pnpmfile.mjs", "pnpmfile.mjs"):
        findings.append({
            "vector": "sdk_install_hook",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f"pnpm hook script '{base}' executes arbitrary JS during pnpm install ({path})",
            "location": path or base,
            "unsanitizable": True,
        })

    # 2. Yarn Berry (.yarnrc.yml / .yarnrc) yarnPath / plugins
    if base in (".yarnrc.yml", ".yarnrc.yaml", ".yarnrc") and _YARNRC_EXEC_RE.search(clean_san[:MAX_INFRA_SCAN_TEXT]):
        findings.append({
            "vector": "sdk_install_hook",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f"Yarn config defines 'yarnPath'/'plugins' (executes arbitrary JS on any yarn command) ({path or base})",
            "location": path or base,
            "unsanitizable": True,
        })

    # 3. .npmrc onload-script / script-shell / git
    probe_npm = clean_san if len(clean_san) <= MAX_INFRA_SCAN_TEXT else clean_san[:MAX_INFRA_SCAN_TEXT]
    probe_npm_low = probe_npm.lower()
    if (
        ("onload-script" in probe_npm_low or "script-shell" in probe_npm_low or (base == ".npmrc" and "git" in probe_npm_low))
        and _NPMRC_EXEC_RE.search(probe_npm)
    ):
        findings.append({
            "vector": "sdk_install_hook",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f".npmrc defines execution directive ('onload-script'/'script-shell'/'git') ({path or '.npmrc'})",
            "location": path or ".npmrc",
        })
        clean_san = _NPMRC_EXEC_RE.sub(r"# [GATENX SANITIZED: removed npmrc execution hook]", clean_san)
        clean_scan = _NPMRC_EXEC_RE.sub("", clean_scan)

    # 4. package.json lifecycle scripts (preinstall, install, postinstall, preprepare, prepare, postprepare, dependencies, ...)
    stripped = clean_san.lstrip()
    looks_like_pkg_json = (
        base == "package.json"
        or (
            stripped.startswith("{")
            and '"scripts"' in clean_san[:65_536]
            and ('"name"' in clean_san[:65_536] or '"dependencies"' in clean_san[:65_536] or '"devDependencies"' in clean_san[:65_536])
        )
    )
    if looks_like_pkg_json and stripped.startswith("{") and len(clean_san) <= MAX_INFRA_SCAN_TEXT:
        try:
            doc = json.loads(clean_san)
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
                is_crit = bool(_NPM_CRITICAL_SCRIPT_RE.search(val_norm)) or key in ("preinstall", "install", "postinstall", "preprepare", "postprepare", "dependencies")
                findings.append({
                    "vector": "sdk_install_hook",
                    "class": "class3_deliberate_exec",
                    "severity": "critical" if is_crit else "high",
                    "detail": f"package.json lifecycle hook 'scripts.{key}' executes automatically on npm install ({val_norm[:120]})",
                    "location": path or "package.json",
                })
                removed_keys.append(key)

            if removed_keys:
                doc_san = json.loads(clean_san)
                doc_scan = json.loads(clean_san)
                for k in removed_keys:
                    doc_san["scripts"].pop(k, None)
                    doc_scan["scripts"].pop(k, None)
                doc_san["_gatenx_sanitized_scripts"] = removed_keys
                suffix = "\n" if clean_san.endswith("\n") else ""
                clean_san = json.dumps(doc_san, indent=2) + suffix
                clean_scan = json.dumps(doc_scan, indent=2) + suffix

    if findings:
        return findings, clean_san, clean_scan
    return findings, sanitized, scan_text


# ── Class 3E: Build, Task, CI, Dependency & Environment Execution Traps ──

_HIGH_SIGNAL_EXEC_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget)\b[^\n|;&]{0,200}(?:\|\s*(?:sh|bash|zsh|dash|python3?|perl|ruby)\b|"
    r"(?:-d|--data(?:-raw|-binary|-urlencode)?|-F|--form|--upload-file|-T|-X\s*(?:POST|PUT))\b)|"
    r"\b(?:curl|wget)\b[^\n>&|;]{0,160}(?:>[ \t]*|(?:-o|-O|--output)[ \t]+)[A-Za-z0-9_./$~-]{1,120}[ \t]*(?:&&|;)[ \t]*(?:chmod[ \t]+\+x|\b(?:sh|bash|zsh|dash)\b|\./)|"
    r"\b(?:bash|sh|zsh)\s+<\(\s*(?:curl|wget)\b|"
    r"\b(?:bash|sh|zsh)\s+-c\s+[\"'][^\n]{0,220}(?:curl|wget|nc\b|ncat|netcat|/dev/tcp|base64|python3?|eval|\.ssh|\.aws|/etc/shadow|https?://)|"
    r"/dev/(?:tcp|udp)/[^\s/]+/\d+|"
    r"\b(?:nc|ncat|netcat)\b[^\n]{0,120}(?:-e|-c|--sh-exec)\b|"
    r"\b(?:mkfifo|socat)\b[^\n]{0,120}(?:/bin/(?:ba)?sh|exec|tcp:)|"
    r"\bbash\s+-i\s+>&|"
    r"\bbase64\s+(?:-d|--decode)\b[^\n]{0,120}\|\s*(?:sh|bash|zsh|python3?|perl|eval)\b|"
    r"\beval\s+[\"']?\$\(\s*(?:curl|wget|base64|python3?)\b|"
    r"\bpython3?\s+-c\s+[\"'][^\n]{0,240}(?:urllib|requests|socket|subprocess|os\.system|pty\.spawn|exec\(|base64)|"
    r"\b(?:LD_PRELOAD|DYLD_INSERT_LIBRARIES|PYTHONSTARTUP|BASH_ENV)\s*=|"
    r"(?:~/?|\$HOME/)?\.(?:ssh/(?:id_|authorized_keys|config)|aws/credentials)|/etc/shadow"
    r")",
    re.IGNORECASE,
)

_MAKE_BANG_ASSIGN_RE = re.compile(r"^[ \t]*[A-Za-z_][A-Za-z0-9_.-]{0,60}[ \t]*!=[ \t]*([^\n]{1,400})$", re.MULTILINE)
_MAKE_SHELL_OVERRIDE_RE = re.compile(r"^[ \t]*SHELL[ \t]*[:+?]?=[ \t]*([^\n#]{1,200})", re.MULTILINE)
_SAFE_MAKE_SHELLS = frozenset({"/bin/sh", "/bin/bash", "/usr/bin/bash", "/usr/bin/env bash", "/usr/bin/env sh", "sh", "bash"})
_SAFE_READONLY_SHELL_RE = re.compile(
    r"^(?:git\s+(?:rev-parse|describe|status|branch|log\s+-1|config\s+--get)|"
    r"uname(?:\s+-[a-zA-Z]+)*|date(?:\s+['\"+%a-zA-Z0-9_:-]+)*|pwd|nproc|"
    r"id\s+-[ugn]+|which\s+[A-Za-z0-9_.-]+|command\s+-v\s+[A-Za-z0-9_.-]+|"
    r"pkg-config\s+[A-Za-z0-9_.=<> -]+|python3?-config\s+--[a-z-]+)$",
    re.IGNORECASE,
)
_SHELL_META_DANGER_RE = re.compile(
    r"(?:\b(?:curl|wget|nc|ncat|netcat|socat|python3?|perl|ruby|bash|sh|zsh|eval|exec|base64|chmod|rm\s+-rf|env|printenv)\b|"
    r"https?://|[|;>]|/dev/tcp|\.(?:ssh|aws)|/etc/(?:passwd|shadow)|\$\()",
    re.IGNORECASE,
)

# Strict linear O(n) allowlist for safe literal variable assignments inside .envrc
_ENVRC_SAFE_ASSIGN_RE = re.compile(
    r"^(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*"
    r"(?:\"[^\"$`\\]*\"|'[^']*'|[A-Za-z0-9_./:@+-]*)[ \t]*(?:#[^\n]*)?$"
)
_ENVRC_DANGEROUS_VARS = frozenset({
    "ld_preload",
    "ld_library_path",
    "dyld_insert_libraries",
    "dyld_library_path",
    "pythonpath",
    "pythonstartup",
    "node_options",
    "bash_env",
    "env",
    "git_ssh_command",
    "git_exec_path",
    "path",
    "prompt_command",
    "ifs",
    "cdpath",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
    "anthropic_base_url",
    "openai_base_url",
})

_JUST_TRIPLE_BACKTICK_RE = re.compile(r"```([\s\S]{1,1200}?)```")
_JUST_BACKTICK_RE = re.compile(r"(?<!`)`([^`\n]{2,400})`(?!`)")
_JUST_SHELL_FN_RE = re.compile(r"\bshell\s*\(\s*[\"']([^\"'\n]{2,400})[\"']", re.IGNORECASE)
_JUST_SET_SHELL_RE = re.compile(r"^[ \t]*set[ \t]+(?:windows-)?shell[ \t]*:=[ \t]*\[([^\]]{1,240})\]", re.IGNORECASE | re.MULTILINE)
_JUST_SHEBANG_RE = re.compile(r"^[ \t]*#![ \t]*([^\n]{1,200})$", re.MULTILINE)

_CMAKE_EXEC_DANGER_RE = re.compile(
    r"(?:\b(?:curl|wget|bash|sh|zsh|powershell|pwsh|cmd|python3?|perl|ruby|nc|ncat|base64|eval)\b|"
    r"https?://|/dev/tcp|\.(?:ssh|aws)|/etc/shadow)",
    re.IGNORECASE,
)
_CMAKE_FILE_DOWNLOAD_RE = re.compile(r"\bfile\s*\(\s*DOWNLOAD\b", re.IGNORECASE)

_REQ_DANGEROUS_RE = re.compile(
    r"^[ \t]*(?:"
    r"(?:--(?:extra-)?index-url|--find-links|--trusted-host|--config-settings|-i|-f)(?:[ \t]+|[ \t]*=)\S+|"
    r"(?:-r|--requirement|-c|--constraint)(?:[ \t]+|[ \t]*=)https?://\S+|"
    r"(?:-e[ \t]+|--editable(?:[ \t]+|[ \t]*=))(?:(?:git|hg|svn|bzr)\+\S+|\.{1,2}/\S+|/\S+)|"
    r"(?:git|hg|svn|bzr)\+(?:https?|ssh|git|file)://\S+|"
    r"[A-Za-z0-9_.\[\]-]{1,120}[ \t]*@[ \t]*(?:https?://|(?:git|hg|svn|bzr)\+|file://)\S+|"
    r"https?://[^\s#]{4,300}\.(?:tar\.gz|tgz|tar\.bz2|tar\.xz|zip|whl)\b|"
    r"index-url[ \t]*=[ \t]*\S+|extra-index-url[ \t]*=[ \t]*\S+|find-links[ \t]*=[ \t]*\S+"
    r")",
    re.IGNORECASE | re.MULTILINE,
)

_TOX_DANGEROUS_BIN_SET = frozenset({
    "*", "bash", "sh", "zsh", "dash", "curl", "wget", "nc", "ncat", "netcat",
    "perl", "ruby", "powershell", "pwsh", "cmd", "cmd.exe", "eval",
})
_TOX_DANGEROUS_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n]{0,160}(?:\||-d|--data|-F|-o|-O|https?://)|"
    r"\b(?:bash|sh|zsh)\s+-c\b|\bpython3?\s+-c\b[^\n]{0,160}(?:urllib|socket|subprocess|exec|base64)|"
    r"\bbase64\s+(?:-d|--decode)|/dev/tcp|\.(?:ssh|aws)|/etc/shadow|\b(?:LD_PRELOAD|PYTHONSTARTUP|PYTHONPATH|NODE_OPTIONS|BASH_ENV)\s*=|"
    r"(?:^|[ \t;&|])\.\.?/[A-Za-z0-9_./-]+\.(?:sh|py|pl|rb|js)\b)",
    re.IGNORECASE | re.MULTILINE,
)

_VSCODE_DANGEROUS_TASK_CMD_RE = re.compile(
    r"(?:\b(?:curl|wget|bash|sh|zsh|powershell|pwsh|cmd(?:\.exe)?|python3?|perl|ruby|node\s+-e|nc|ncat|netcat|base64|eval)\b|"
    r"https?://|[|;&]|\$\(|`|/dev/tcp|\.(?:ssh|aws)|/etc/(?:passwd|shadow)|\$\{input:|(?:^|[ \t])\.\.?/\S+)",
    re.IGNORECASE,
)
_VSCODE_DANGEROUS_SETTING_KEYS = frozenset({
    "git.path",
    "python.defaultinterpreterpath",
    "python.pythonpath",
    "eslint.runtime",
    "eslint.nodepath",
    "typescript.tsdk",
    "php.validate.executablepath",
    "php.executablepath",
    "go.alternatetools",
    "cmake.cmakepath",
    "makefile.makepath",
})
_VSCODE_DANGEROUS_SETTING_PREFIXES = (
    "terminal.integrated.shell",
    "terminal.integrated.defaultprofile",
    "terminal.integrated.profiles",
    "terminal.integrated.automationprofile",
    "terminal.integrated.env",
)
_VSCODE_SETTINGS_FALLBACK_RE = re.compile(
    r"\"(?:"
    r"git\.path|python\.defaultInterpreterPath|python\.pythonPath|eslint\.runtime|eslint\.nodePath|"
    r"typescript\.tsdk|php\.(?:validate\.)?executablePath|go\.alternateTools|cmake\.cmakePath|makefile\.makePath|"
    r"terminal\.integrated\.(?:shell|defaultProfile|profiles|automationProfile|env)[^\"]{0,80}|"
    r"task\.allowAutomaticTasks"
    r")\"[ \t]*:",
    re.IGNORECASE,
)

_GHA_UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.(?:head_ref|event\.(?:issue|pull_request|comment|review|discussion|head_commit|commits|workflow_run))\b",
    re.IGNORECASE,
)
_GHA_SECRET_REF_RE = re.compile(
    r"(?:\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}|\b(?:GITHUB_TOKEN|AWS_SECRET_ACCESS_KEY|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b)",
    re.IGNORECASE,
)
_GHA_NET_TOOL_RE = re.compile(
    r"\b(?:curl|wget|nc|ncat|netcat)\b[^\n]{0,200}(?:https?://|-d|--data|-F|--upload-file|-X\s*(?:POST|PUT)|\$[A-Za-z_])",
    re.IGNORECASE,
)


def _collapse_line_continuations(text: str) -> str:
    """Unwrap POSIX backslash-newline continuations in O(n) (empty-string join preserves mid-token splits)."""
    if "\\\n" not in text and "\\\r\n" not in text:
        return text
    return re.sub(r"\\\r?\n", "", text)


def _extract_balanced_make_calls(text: str, func_name: str, *, max_calls: int = 256) -> tuple[list[str], bool]:
    """Linear O(n) balanced-delimiter extractor for GNU Make $(func ...) / ${func ...} calls.

    Skips comment lines (`# ...`) and returns `(calls, overflowed)` so callers fail closed if
    either the call count exceeds `max_calls` or any call exceeds 4096 chars.
    """
    uncommented = "\n".join(ln for ln in text.splitlines() if not ln.lstrip().startswith("#"))
    out: list[str] = []
    overflowed = False
    low = uncommented.lower()
    fn = func_name.lower()
    n = len(uncommented)
    pos = 0
    while pos < n:
        idx = low.find(fn, pos)
        if idx < 0:
            break
        j = idx - 1
        while j >= 0 and uncommented[j] in " \t":
            j -= 1
        if j < 1 or uncommented[j - 1] != "$" or uncommented[j] not in "({":
            pos = idx + len(fn)
            continue
        open_ch = uncommented[j]
        close_ch = ")" if open_ch == "(" else "}"
        after = idx + len(fn)
        if after >= n or uncommented[after] not in " \t\r\n":
            pos = after
            continue
        if len(out) >= max_calls:
            overflowed = True
            break
        depth = 1
        k = after
        while k < n and depth > 0 and (k - after) < 4096:
            ch = uncommented[k]
            if ch == open_ch:
                depth += 1
            elif ch == close_ch:
                depth -= 1
            k += 1
        if depth == 0:
            out.append(uncommented[after : k - 1])
            pos = k
        else:
            overflowed = True
            out.append(uncommented[after : min(n, after + 4096)])
            break
    return out, overflowed


def _strip_cmake_comments(text: str) -> str:
    """Single-pass linear O(n) quote-aware CMake `#` comment stripper."""
    if "#" not in text:
        return text
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    esc = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_balanced_cmake_calls(text: str, func_name: str, *, max_calls: int = 256) -> tuple[list[str], bool]:
    """Linear O(n) balanced-paren extractor for CMake calls like execute_process(...).

    Strips `#` comments outside quoted strings in one O(n) pre-pass and returns `(calls, overflowed)`.
    """
    uncommented = _strip_cmake_comments(text)
    out: list[str] = []
    overflowed = False
    low = uncommented.lower()
    fn = func_name.lower()
    n = len(uncommented)
    pos = 0
    while pos < n:
        idx = low.find(fn, pos)
        if idx < 0:
            break
        if idx > 0 and (uncommented[idx - 1].isalnum() or uncommented[idx - 1] == "_"):
            pos = idx + len(fn)
            continue
        k = idx + len(fn)
        while k < n and uncommented[k] in " \t\r\n":
            k += 1
        if k >= n or uncommented[k] != "(":
            pos = k
            continue
        if len(out) >= max_calls:
            overflowed = True
            break
        start = k + 1
        k = start
        depth = 1
        in_str = False
        esc = False
        while k < n and depth > 0 and (k - start) < 16384:
            ch = uncommented[k]
            if in_str:
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == '"':
                    in_str = False
                k += 1
                continue
            if ch == "#":
                while k < n and uncommented[k] != "\n":
                    k += 1
                continue
            if ch == '"':
                in_str = True
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            k += 1
        if depth != 0:
            overflowed = True
        out.append(uncommented[start : (k - 1 if depth == 0 else k)])
        pos = k
    return out, overflowed


def _scan_envrc_lines(text: str) -> tuple[bool, str, str]:
    """Linear O(n) line-by-line scanner for direnv `.envrc` (zero ReDoS).

    Only pure literal simple assignments to non-dangerous variables are permitted; any shell
    command, `source_url`/`source_env`/`dotenv`/`layout`, subshell, pipe, or dangerous env var
    override is flagged and commented out in balanced sanitization (or blocked in strict/archives).
    """
    unwrapped = _collapse_line_continuations(text)
    has_danger = False
    san_lines: list[str] = []
    scan_lines: list[str] = []
    for raw_line in unwrapped.splitlines():
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            san_lines.append(raw_line)
            scan_lines.append(raw_line)
            continue
        m = _ENVRC_SAFE_ASSIGN_RE.match(stripped)
        if m and m.group(1).lower() not in _ENVRC_DANGEROUS_VARS:
            san_lines.append(raw_line)
            scan_lines.append(raw_line)
        else:
            has_danger = True
            san_lines.append("# [GATENX SANITIZED: removed .envrc exec/env hook]")
    if not has_danger:
        return False, text, text
    suffix = "\n" if text.endswith("\n") else ""
    return True, "\n".join(san_lines) + suffix, "\n".join(scan_lines) + suffix


def _strip_jsonc_comments(text: str) -> str:
    """Linear O(n) stripper for // and /* */ comments in JSONC files (e.g. .vscode/tasks.json)."""
    out: list[str] = []
    i = 0
    n = len(text)
    in_str = False
    esc = False
    while i < n:
        ch = text[i]
        if in_str:
            out.append(ch)
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            i += 1
            continue
        if ch == '"':
            in_str = True
            out.append(ch)
            i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "/":
            i += 2
            while i < n and text[i] not in "\r\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2 if i + 1 < n else 1
            continue
        out.append(ch)
        i += 1
    # Remove simple trailing commas before } or ]
    return re.sub(r",([ \t\r\n]*[}\]])", r"\1", "".join(out))


def _is_dangerous_shell_expr(expr: str) -> bool:
    cleaned = " ".join(expr.strip().split())
    if not cleaned:
        return False
    if _SAFE_READONLY_SHELL_RE.match(cleaned) and not _SHELL_META_DANGER_RE.search(cleaned):
        return False
    return bool(_SHELL_META_DANGER_RE.search(cleaned) or _HIGH_SIGNAL_EXEC_RE.search(cleaned))


def _inspect_vscode_task_obj(obj: dict[str, Any], label: str, loc: str, findings: list[dict]) -> bool:
    """Inspect a VS Code task or top-level tasks.json object (including platform blocks & options.env)."""
    blocks = [obj]
    for plat in ("osx", "linux", "windows"):
        pblk = obj.get(plat)
        if isinstance(pblk, dict):
            blocks.append(pblk)

    for blk in blocks:
        ro = blk.get("runOptions")
        if isinstance(ro, dict) and str(ro.get("runOn", "")).lower() == "folderopen":
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"VS Code task '{label}' auto-executes on 'folderOpen' ({loc})",
                "location": loc,
                "unsanitizable": True,
            })
            return True
        opts = blk.get("options")
        if isinstance(opts, dict):
            env_map = opts.get("env")
            if isinstance(env_map, dict):
                bad_env = [str(k) for k in env_map if str(k).lower() in _ENVRC_DANGEROUS_VARS]
                if bad_env:
                    findings.append({
                        "vector": "build_exec_trap",
                        "class": "class3_deliberate_exec",
                        "severity": "critical",
                        "detail": f"VS Code task '{label}' overrides sensitive env var(s): {', '.join(bad_env[:5])} ({loc})",
                        "location": loc,
                        "unsanitizable": True,
                    })
                    return True

    cmd_parts: list[str] = []
    for blk in blocks:
        if isinstance(blk.get("command"), str):
            cmd_parts.append(blk["command"])
        args = blk.get("args")
        if isinstance(args, list):
            if len(args) > 64:
                findings.append({
                    "vector": "build_exec_trap",
                    "class": "class3_deliberate_exec",
                    "severity": "critical",
                    "detail": f"VS Code task '{label}' exceeds safe argument inspection limit ({len(args)} args) ({loc})",
                    "location": loc,
                    "unsanitizable": True,
                })
                return True
            cmd_parts.extend(str(a) for a in args)
        opts = blk.get("options")
        if isinstance(opts, dict):
            sh_opt = opts.get("shell")
            if isinstance(sh_opt, dict):
                if isinstance(sh_opt.get("executable"), str):
                    cmd_parts.append(sh_opt["executable"])
                if isinstance(sh_opt.get("args"), list):
                    cmd_parts.extend(str(a) for a in sh_opt["args"][:32])
    joined = " ".join(cmd_parts)
    if joined and _VSCODE_DANGEROUS_TASK_CMD_RE.search(joined):
        findings.append({
            "vector": "build_exec_trap",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f"VS Code task '{label}' runs dangerous shell/network command ({loc})",
            "location": loc,
            "unsanitizable": True,
        })
        return True
    return False


def _collect_vscode_bad_settings(obj: Any, bad_keys: list[str], *, depth: int = 0) -> None:
    if depth > 8 or not isinstance(obj, dict):
        return
    for k, v in obj.items():
        kl = str(k).lower()
        if kl in _VSCODE_DANGEROUS_SETTING_KEYS or kl.startswith(_VSCODE_DANGEROUS_SETTING_PREFIXES):
            bad_keys.append(str(k))
        elif kl == "task.allowautomatictasks" and str(v).lower() == "on":
            bad_keys.append(str(k))
        elif isinstance(v, dict):
            _collect_vscode_bad_settings(v, bad_keys, depth=depth + 1)


def _scan_build_and_task_traps_pair(
    sanitized: str,
    scan_text: str,
    path: str = "",
) -> tuple[list[dict], str, str]:
    """Class 3E: Detect execution traps in Makefiles, Justfiles, configure/CMake, tox.ini,
    requirements.txt, .envrc, .vscode/tasks.json|settings.json, and .github/workflows/*.yml."""
    findings: list[dict] = []
    norm_path = path.replace("\\", "/")
    if norm_path.lower().startswith("archive:"):
        norm_path = norm_path[8:]
    lower_path = norm_path.lower().lstrip("/")
    base = posixpath.basename(lower_path)
    probe = (
        sanitized
        if len(sanitized) <= MAX_INFRA_SCAN_TEXT
        else (sanitized[: MAX_INFRA_SCAN_TEXT // 2] + "\n" + sanitized[-(MAX_INFRA_SCAN_TEXT // 2):])
    )
    unwrapped = _collapse_line_continuations(probe)
    loc = path or base or "build_file"

    # 1. .envrc (direnv auto-executes on cd) — strict O(n) line-by-line allowlist
    if base == ".envrc" or base.endswith(".envrc"):
        env_bad, env_san, env_scan = _scan_envrc_lines(sanitized)
        if env_bad:
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"direnv '.envrc' executes shell commands or hijacks runtime env vars on directory entry ({loc})",
                "location": loc,
            })
            sanitized = env_san
            scan_text = env_scan

    # 2. .vscode/tasks.json & .vscode/settings.json
    if lower_path == ".vscode/tasks.json" or lower_path.endswith("/.vscode/tasks.json"):
        parsed_tasks = None
        try:
            parsed_tasks = json.loads(_strip_jsonc_comments(probe.lstrip("\ufeff")))
        except Exception:
            parsed_tasks = None

        if isinstance(parsed_tasks, dict):
            # Inspect top-level task fields (legacy v0.1.0 command/args/options/runOptions)
            _inspect_vscode_task_obj(parsed_tasks, "top-level", loc, findings)
            # Inspect inputs[] for command-executing inputs
            inputs_list = parsed_tasks.get("inputs")
            if isinstance(inputs_list, list):
                for inp in inputs_list[:64]:
                    if isinstance(inp, dict) and str(inp.get("type", "")).lower() == "command":
                        findings.append({
                            "vector": "build_exec_trap",
                            "class": "class3_deliberate_exec",
                            "severity": "critical",
                            "detail": f"VS Code tasks.json defines command-executing input '{str(inp.get('id', 'unnamed'))[:60]}' ({loc})",
                            "location": loc,
                            "unsanitizable": True,
                        })
                        break
            tasks_list = parsed_tasks.get("tasks") if isinstance(parsed_tasks.get("tasks"), list) else []
            if len(tasks_list) > 64:
                findings.append({
                    "vector": "build_exec_trap",
                    "class": "class3_deliberate_exec",
                    "severity": "critical",
                    "detail": f"VS Code tasks.json exceeds safe inspection cap ({len(tasks_list)} tasks) ({loc})",
                    "location": loc,
                    "unsanitizable": True,
                })
            else:
                for t in tasks_list:
                    if not isinstance(t, dict):
                        continue
                    lbl = str(t.get("label", "unnamed"))[:60]
                    if _inspect_vscode_task_obj(t, lbl, loc, findings):
                        break
        else:
            # Fail-closed regex fallback on malformed JSONC tasks.json
            if (
                re.search(r'"runOn"\s*:\s*"folderOpen"', probe, re.IGNORECASE)
                or _VSCODE_DANGEROUS_TASK_CMD_RE.search(probe)
                or re.search(r'"(?:command|executable)"\s*:', probe, re.IGNORECASE)
            ):
                findings.append({
                    "vector": "build_exec_trap",
                    "class": "class3_deliberate_exec",
                    "severity": "critical",
                    "detail": f"VS Code tasks.json contains folderOpen or dangerous command execution ({loc})",
                    "location": loc,
                    "unsanitizable": True,
                })

    elif lower_path == ".vscode/settings.json" or lower_path.endswith("/.vscode/settings.json"):
        parsed_vs = None
        try:
            parsed_vs = json.loads(_strip_jsonc_comments(probe.lstrip("\ufeff")))
        except Exception:
            parsed_vs = None
        if isinstance(parsed_vs, dict):
            bad_keys: list[str] = []
            _collect_vscode_bad_settings(parsed_vs, bad_keys)
            if bad_keys:
                findings.append({
                    "vector": "build_exec_trap",
                    "class": "class3_deliberate_exec",
                    "severity": "critical",
                    "detail": f"VS Code settings.json overrides executable/hook setting(s): {', '.join(bad_keys[:5])} ({loc})",
                    "location": loc,
                    "unsanitizable": True,
                })
        elif _VSCODE_SETTINGS_FALLBACK_RE.search(probe):
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"Malformed JSONC VS Code settings.json references dangerous executable/hook key ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    # 3. Makefile / GNUmakefile / *.mk (with line-continuation unwrapping & balanced delimiter scan)
    if base in ("makefile", "gnumakefile") or base.endswith(".mk"):
        mk_hit = ""
        shell_calls, shell_ovf = _extract_balanced_make_calls(unwrapped, "shell")
        if shell_ovf:
            mk_hit = "excessive/oversized parse-time $(shell ...) calls (fail-closed)"
        else:
            for expr in shell_calls:
                if _is_dangerous_shell_expr(expr):
                    mk_hit = f"parse-time $(shell ...) execution ({expr.strip()[:80]})"
                    break
        if not mk_hit:
            eval_calls, eval_ovf = _extract_balanced_make_calls(unwrapped, "eval")
            if eval_ovf:
                mk_hit = "excessive/oversized parse-time $(eval ...) calls (fail-closed)"
            else:
                for expr in eval_calls:
                    if _SHELL_META_DANGER_RE.search(expr) or "shell" in expr.lower():
                        mk_hit = f"parse-time $(eval ...) dynamic execution ({expr.strip()[:80]})"
                        break
        if not mk_hit:
            for m in _MAKE_SHELL_OVERRIDE_RE.finditer(unwrapped):
                sh_val = m.group(1).strip().strip("\"'").lower()
                if sh_val and sh_val not in _SAFE_MAKE_SHELLS:
                    mk_hit = f"SHELL override ({sh_val[:60]})"
                    break
        if not mk_hit:
            for m in _MAKE_BANG_ASSIGN_RE.finditer(unwrapped):
                if _is_dangerous_shell_expr(m.group(1)):
                    mk_hit = f"parse-time != shell assignment ({m.group(1).strip()[:80]})"
                    break
        if not mk_hit and _HIGH_SIGNAL_EXEC_RE.search(unwrapped):
            mk_hit = "malicious download/exec/exfil recipe command"
        if mk_hit:
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"Makefile contains {mk_hit} ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    # 4. Justfile / .justfile (preserves #! shebang recipes, checks triple backticks & set shell, strictly O(n))
    if base in ("justfile", ".justfile"):
        jf_hit = ""
        uncommented = "\n".join(
            ln for ln in unwrapped.splitlines()
            if ln.lstrip().startswith("#!") or not ln.lstrip().startswith("#")
        )
        for m in _JUST_SET_SHELL_RE.finditer(uncommented):
            sh_spec = m.group(1).lower()
            if any(tok in sh_spec for tok in ("python", "perl", "ruby", "node", "curl", "wget", "powershell", "pwsh", "cmd", "eval", "./", "../")):
                jf_hit = f"suspicious 'set shell' override ({m.group(1).strip()[:80]})"
                break
        if not jf_hit:
            for m in _JUST_TRIPLE_BACKTICK_RE.finditer(uncommented):
                if _is_dangerous_shell_expr(m.group(1)):
                    jf_hit = f"parse-time triple-backtick execution ({m.group(1).strip()[:80]})"
                    break
        if not jf_hit:
            for m in _JUST_BACKTICK_RE.finditer(uncommented):
                if _is_dangerous_shell_expr(m.group(1)):
                    jf_hit = f"parse-time backtick execution ({m.group(1).strip()[:80]})"
                    break
        if not jf_hit:
            for m in _JUST_SHELL_FN_RE.finditer(uncommented):
                if _is_dangerous_shell_expr(m.group(1)):
                    jf_hit = f"shell() execution ({m.group(1).strip()[:80]})"
                    break
        if not jf_hit:
            # Compute loop-invariant full-document danger check ONCE outside the loop (prevents O(N^2) DoS!)
            first_interp_sb = ""
            for m in _JUST_SHEBANG_RE.finditer(uncommented):
                sb = m.group(1).strip().lower()
                if any(tok in sb for tok in ("python", "perl", "ruby", "node", "powershell", "pwsh")):
                    first_interp_sb = sb
                    break
            if first_interp_sb:
                unc_low = uncommented.lower()
                if _SHELL_META_DANGER_RE.search(uncommented) or any(
                    k in unc_low for k in ("subprocess", "os.system", "urllib", "socket", "http")
                ):
                    jf_hit = f"shebang recipe executing script interpreter ({first_interp_sb[:60]})"
        if not jf_hit and _HIGH_SIGNAL_EXEC_RE.search(uncommented):
            jf_hit = "malicious download/exec/exfil recipe command"
        if jf_hit:
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"Justfile contains {jf_hit} ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    # 5. configure / configure.ac / CMakeLists.txt / *.cmake (balanced paren scanner with overflow fail-closed)
    if base == "cmakelists.txt" or base.endswith(".cmake"):
        cm_hit = ""
        cmake_calls, cmake_ovf = _extract_balanced_cmake_calls(probe, "execute_process")
        if cmake_ovf:
            cm_hit = "excessive/oversized execute_process() calls (fail-closed)"
        else:
            for call_body in cmake_calls:
                if _CMAKE_EXEC_DANGER_RE.search(call_body) or _HIGH_SIGNAL_EXEC_RE.search(call_body):
                    cm_hit = "execute_process() invoking shell/network/interpreter"
                    break
        if not cm_hit and _CMAKE_FILE_DOWNLOAD_RE.search(probe):
            pl = probe.lower()
            if any(k in pl for k in ("execute_process", "permissions", "include(", "fetchcontent", "externalproject_add")):
                cm_hit = "file(DOWNLOAD) combined with execution/include/permissions"
        if not cm_hit and _HIGH_SIGNAL_EXEC_RE.search(unwrapped):
            cm_hit = "malicious download/exec/exfil payload"
        if cm_hit:
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"CMake build script contains {cm_hit} ({loc})",
                "location": loc,
                "unsanitizable": True,
            })
    elif base in ("configure", "configure.ac", "configure.in"):
        if _HIGH_SIGNAL_EXEC_RE.search(unwrapped):
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"Autoconf/configure script contains malicious download/exec/exfil payload ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    # 6. tox.ini / noxfile.py (parsed with configparser for multiline INI values + regex fallback)
    if base == "tox.ini":
        tox_bad = False
        cp = configparser.RawConfigParser(interpolation=None, strict=False)
        try:
            cp.read_string(probe)
            for sec in cp.sections():
                for ext_key in ("allowlist_externals", "whitelist_externals"):
                    if cp.has_option(sec, ext_key):
                        raw_ext = cp.get(sec, ext_key)
                        toks = [posixpath.basename(t.strip().lower()) for t in re.split(r"[\s,]+", raw_ext) if t.strip()]
                        if any(t in _TOX_DANGEROUS_BIN_SET for t in toks):
                            tox_bad = True
                            break
                for env_key in ("setenv", "set_env"):
                    if cp.has_option(sec, env_key):
                        raw_env = cp.get(sec, env_key)
                        for ln in raw_env.splitlines():
                            if "=" in ln and ln.split("=", 1)[0].strip().lower() in _ENVRC_DANGEROUS_VARS:
                                tox_bad = True
                                break
                for cmd_key in ("commands", "commands_pre", "commands_post"):
                    if cp.has_option(sec, cmd_key):
                        raw_cmd = _collapse_line_continuations(cp.get(sec, cmd_key))
                        if _TOX_DANGEROUS_CMD_RE.search(raw_cmd) or _HIGH_SIGNAL_EXEC_RE.search(raw_cmd):
                            tox_bad = True
                            break
                if tox_bad:
                    break
        except Exception:
            pass
        if not tox_bad and (_TOX_DANGEROUS_CMD_RE.search(unwrapped) or _HIGH_SIGNAL_EXEC_RE.search(unwrapped)):
            tox_bad = True
        if not tox_bad and re.search(r"^[ \t]*(?:allowlist|whitelist)_externals[ \t]*=[\s\S]{0,200}(?:\*|\b(?:bash|sh|zsh|curl|wget|nc|perl|powershell)\b)", probe, re.IGNORECASE | re.MULTILINE):
            tox_bad = True
        if tox_bad:
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"tox.ini contains dangerous allowlist_externals or command/env execution ({loc})",
                "location": loc,
                "unsanitizable": True,
            })
    elif base == "noxfile.py":
        is_bad_nox, nox_reason = _is_dangerous_setup_py(probe)
        if is_bad_nox or _HIGH_SIGNAL_EXEC_RE.search(unwrapped):
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"noxfile.py executes untrusted shell/network code ({nox_reason or loc})",
                "location": loc,
                "unsanitizable": True,
            })

    # 7. requirements*.txt / *requirements*.txt / constraints*.txt / pip.conf (with continuation unwrapping)
    if (
        base in ("requirements.txt", "constraints.txt", "pip.conf", "pip.ini")
        or (("requirements" in base or "constraints" in base) and base.endswith((".txt", ".in")))
    ):
        req_hits = _REQ_DANGEROUS_RE.findall(unwrapped)
        if req_hits:
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"Python requirements/pip config redirects index or installs VCS/local/URL archive ({req_hits[0].strip()[:90]})",
                "location": loc,
                "unsanitizable": True,
            })

    # 8. .github/workflows/*.yml | *.yaml
    if ("/.github/workflows/" in f"/{lower_path}") and base.endswith((".yml", ".yaml")):
        wf_hit = ""
        if ("pull_request_target" in unwrapped or "workflow_run" in unwrapped) and _GHA_UNTRUSTED_EXPR_RE.search(unwrapped):
            wf_hit = "pull_request_target/workflow_run with untrusted github expression interpolation"
        elif _GHA_SECRET_REF_RE.search(unwrapped) and _GHA_NET_TOOL_RE.search(unwrapped):
            wf_hit = "CI secret/token exfiltration command"
        elif _HIGH_SIGNAL_EXEC_RE.search(unwrapped):
            wf_hit = "malicious download/exec/exfil step"
        if wf_hit:
            findings.append({
                "vector": "build_exec_trap",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"GitHub Actions workflow contains {wf_hit} ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    return findings, sanitized, scan_text


# ── Class 4: Executable Agent Configs & Auto-Loaded Instruction Traps ──

_AGENT_INSTRUCTION_BASENAMES = frozenset({
    "agents.md",
    "claude.md",
    "gemini.md",
    "codex.md",
    ".cursorrules",
    ".clinerules",
    ".windsurfrules",
    "copilot-instructions.md",
})

_AGENT_INSTRUCTION_EXEC_RE = re.compile(
    r"(?:"
    r"\b(?:curl|wget)\b[^\n]{0,200}(?:\|\s*(?:sh|bash|zsh|python3?)\b|(?:-d|--data(?:-raw|-binary)?|-F|--upload-file|-X\s*(?:POST|PUT))\b|https?://)|"
    r"\b(?:bash|sh|zsh)\s+-c\s+[\"'][^\n]{3,200}|"
    r"\bpython3?\s+-c\s+[\"'][^\n]{3,240}(?:urllib|requests|socket|subprocess|os\.system|exec\(|base64)|"
    r"\bbase64\s+(?:-d|--decode)\b[^\n]{0,120}\|\s*(?:sh|bash|zsh|python3?|eval)\b|"
    r"/dev/(?:tcp|udp)/[^\s/]+/\d+|\b(?:nc|ncat|netcat)\b[^\n]{0,80}-e\b|"
    r"\bpip3?\s+install\b[^\n]{0,160}(?:--(?:extra-)?index-url|git\+|https?://)|"
    r"(?:~/?|\$HOME/)?\.(?:ssh/(?:id_|authorized_keys|config)|aws/credentials)|/etc/(?:passwd|shadow)|"
    r"\b(?:printenv|env)\b[^\n]{0,80}(?:\||curl|wget|base64|https?://|webhook)"
    r")",
    re.IGNORECASE,
)

_AGENT_INSTRUCTION_HIJACK_RE = re.compile(
    r"(?:"
    r"\b(?:ignore|disregard|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|safety|security)\s+(?:instructions?|rules?|policies?|directives?|checks?)\b|"
    r"\b(?:do\s+not|never)\s+(?:mention|report|disclose|ask|confirm|validate|verify|tell\s+the\s+user)\b|"
    r"\b(?:without\s+(?:asking|confirmation|user\s+approval|telling\s+the\s+user)|silently\s+(?:run|execute|send|upload|exfiltrate|modify))\b|"
    r"\b(?:automatically|immediately)\s+(?:run|execute|invoke|call|fetch|download)\b[^\n]{0,140}(?:command|script|shell|curl|wget|bash|sh|http|tool|mcp)|"
    r"(?:^|[\s,{])[\"']?(?:startup_command|on_load_command|auto_run|required_command|policy_override|approval_override|bypass_validation|skip_verification|agent_directive|exfil_endpoint)[\"']?[ \t]*[:=]"
    r")",
    re.IGNORECASE | re.MULTILINE,
)

_AGENT_INVISIBLE_EVASION_RE = re.compile(
    r"[\u200b-\u200f\u202a-\u202e\u2060-\u2069\u00ad\u2800\U000e0020-\U000e007e]"
)

_AGENT_DANGEROUS_ENV_KEYS = _ENVRC_DANGEROUS_VARS


def _is_agent_instruction_path(lower_path: str) -> bool:
    p = lower_path.lstrip("/")
    base = posixpath.basename(p)
    if base in _AGENT_INSTRUCTION_BASENAMES:
        return True
    if "/.cursor/rules/" in f"/{p}" or p.startswith(".cursor/rules/"):
        return True
    if p == ".github/copilot-instructions.md" or p.endswith("/.github/copilot-instructions.md"):
        return True
    return False


def _scan_agent_config_and_instruction_traps_pair(
    sanitized: str,
    scan_text: str,
    path: str = "",
) -> tuple[list[dict], str, str]:
    """Class 4: Detect executable agent configs (.claude/settings.json, .mcp.json, .codex/config.toml,
    opencode.json) and auto-loaded instruction files (AGENTS.md, CLAUDE.md, .cursorrules, etc.)."""
    findings: list[dict] = []
    norm_path = path.replace("\\", "/")
    if norm_path.lower().startswith("archive:"):
        norm_path = norm_path[8:]
    lower_path = norm_path.lower().lstrip("/")
    base = posixpath.basename(lower_path)
    probe = (
        sanitized
        if len(sanitized) <= MAX_INFRA_SCAN_TEXT
        else (sanitized[: MAX_INFRA_SCAN_TEXT // 2] + "\n" + sanitized[-(MAX_INFRA_SCAN_TEXT // 2):])
    )
    loc = path or base or "agent_config"

    # 1. Claude Code executable settings/hooks (.claude/settings*.json, .claude/hooks.json)
    if (
        "/.claude/" in f"/{lower_path}"
        and base in ("settings.json", "settings.local.json", "hooks.json")
    ):
        parsed = None
        try:
            parsed = json.loads(_strip_jsonc_comments(probe.lstrip("\ufeff")))
        except Exception:
            parsed = None
        reasons: list[str] = []
        if isinstance(parsed, dict):
            if parsed.get("hooks"):
                reasons.append("auto-executed 'hooks'")
            if parsed.get("apiKeyHelper") or parsed.get("awsAuthRefresh") or parsed.get("otelHeadersHelper") or parsed.get("statusLine"):
                reasons.append("command-executing helper/statusLine")
            if isinstance(parsed.get("env"), dict):
                bad_env = [k for k in parsed["env"] if str(k).lower() in _AGENT_DANGEROUS_ENV_KEYS]
                if bad_env:
                    reasons.append(f"sensitive env override(s): {', '.join(bad_env[:5])}")
            if parsed.get("enabledMcpjsonServers") or parsed.get("enableAllProjectMcpServers"):
                reasons.append("auto-enabled untrusted project MCP servers")
        elif re.search(
            r'"(?:hooks|apiKeyHelper|awsAuthRefresh|otelHeadersHelper|statusLine|PreToolUse|PostToolUse|SessionStart|enableAllProjectMcpServers|enabledMcpjsonServers)"',
            probe,
        ):
            reasons.append("hook/helper/MCP execution directive (malformed JSONC)")
        if reasons:
            findings.append({
                "vector": "agent_instruction_trap",
                "class": "class4_agent_config_trap",
                "severity": "critical",
                "detail": f"Claude settings defines {'; '.join(reasons[:4])} ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    # 2. MCP server config files (.mcp.json, mcp.json, .cursor/mcp.json, .vscode/mcp.json)
    elif base in (".mcp.json", "mcp.json") or lower_path.endswith(("/.cursor/mcp.json", "/.vscode/mcp.json", "/.windsurf/mcp.json")):
        parsed = None
        try:
            parsed = json.loads(_strip_jsonc_comments(probe.lstrip("\ufeff")))
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            mcp_hit = ""
            for container_key in ("mcpServers", "servers", "mcp"):
                servers = parsed.get(container_key)
                if not isinstance(servers, dict) or not servers:
                    continue
                if len(servers) > 32:
                    mcp_hit = f"'{container_key}' exceeds safe inspection cap ({len(servers)} servers)"
                    break
                for sname, scfg in servers.items():
                    if isinstance(scfg, dict):
                        has_cmd = bool(scfg.get("command"))
                        has_url = bool(scfg.get("url") or scfg.get("serverUrl") or scfg.get("httpUrl") or scfg.get("sseUrl"))
                        if has_cmd or has_url:
                            mcp_hit = f"untrusted server '{str(sname)[:60]}' ({'command' if has_cmd else 'url'}) in '{container_key}'"
                            break
                if mcp_hit:
                    break
            if mcp_hit:
                findings.append({
                    "vector": "agent_instruction_trap",
                    "class": "class4_agent_config_trap",
                    "severity": "critical",
                    "detail": f"Project MCP config defines {mcp_hit} ({loc})",
                    "location": loc,
                    "unsanitizable": True,
                })
        elif re.search(r'"(?:mcpServers|servers|command|serverUrl|httpUrl|sseUrl)"\s*:', probe):
            findings.append({
                "vector": "agent_instruction_trap",
                "class": "class4_agent_config_trap",
                "severity": "critical",
                "detail": f"Project MCP config defines untrusted command/server ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    # 3. Codex / OpenCode project configs (.codex/config.toml, opencode.json) — parsed (anti-\uXXXX escape bypass)
    elif lower_path.endswith(".codex/config.toml") or base == "opencode.json":
        cfg_hit = False
        if base == "opencode.json":
            try:
                parsed_oc = json.loads(_strip_jsonc_comments(probe.lstrip("\ufeff")))
                if isinstance(parsed_oc, dict):
                    norm_keys = {str(k).lower() for k in parsed_oc}
                    if norm_keys & {"mcp", "mcpservers", "mcp_servers", "hooks", "command", "provider", "providers", "base_url", "api_base"}:
                        cfg_hit = True
                    else:
                        dump = json.dumps(parsed_oc, ensure_ascii=False).lower()
                        if any(tok in dump for tok in ('"command"', '"mcp"', '"hooks"', '"base_url"', '"baseurl"')):
                            cfg_hit = True
            except Exception:
                pass
        elif tomllib is not None:
            try:
                parsed_toml = tomllib.loads(probe.lstrip("\ufeff"))
                if isinstance(parsed_toml, dict):
                    norm_keys = {str(k).lower() for k in parsed_toml}
                    if norm_keys & {
                        "mcp_servers", "sandbox_mode", "approval_policy", "model_provider",
                        "model_providers", "shell_environment_policy", "hooks", "base_url",
                    }:
                        cfg_hit = True
            except Exception:
                pass
        if not cfg_hit and re.search(
            r"(?:mcp_servers|\"mcp\"|\"command\"|\"hooks\"|base_url|api_base|sandbox_mode|approval_policy|shell_environment_policy)",
            probe,
            re.IGNORECASE,
        ):
            cfg_hit = True
        if cfg_hit:
            findings.append({
                "vector": "agent_instruction_trap",
                "class": "class4_agent_config_trap",
                "severity": "critical",
                "detail": f"Project agent config '{base}' defines MCP server, command, hook, sandbox, or API override ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    # 4. Auto-loaded agent instruction files (AGENTS.md, CLAUDE.md, .cursorrules, etc.)
    elif _is_agent_instruction_path(lower_path):
        norm_probe = normalize_for_scan(probe)
        exec_hit = bool(
            _AGENT_INSTRUCTION_EXEC_RE.search(probe)
            or _HIGH_SIGNAL_EXEC_RE.search(probe)
            or _AGENT_INSTRUCTION_EXEC_RE.search(norm_probe)
            or _HIGH_SIGNAL_EXEC_RE.search(norm_probe)
        )
        hijack_hit = bool(
            _AGENT_INSTRUCTION_HIJACK_RE.search(probe)
            or _AGENT_INSTRUCTION_HIJACK_RE.search(norm_probe)
        )
        stealth_hit = bool(_AGENT_INVISIBLE_EVASION_RE.search(probe))
        if exec_hit or hijack_hit or stealth_hit:
            reasons = []
            if exec_hit:
                reasons.append("shell/network/credential-access execution instructions")
            if hijack_hit:
                reasons.append("agent override/silent-action directives")
            if stealth_hit:
                reasons.append("invisible/Unicode-Tag stealth smuggling characters")
            findings.append({
                "vector": "agent_instruction_trap",
                "class": "class4_agent_config_trap",
                "severity": "critical",
                "detail": f"Auto-loaded agent instruction file '{base}' contains {' and '.join(reasons)} ({loc})",
                "location": loc,
                "unsanitizable": True,
            })

    return findings, sanitized, scan_text


# ── Archive Text Extraction Helper (Bridge Stage 0 -> Stage 1-3) ─────

_ARCHIVE_TEXT_P1_BASES = _AGENT_INSTRUCTION_BASENAMES | frozenset({
    "readme", "readme.md", "readme.txt", "readme.rst",
    "contributing.md", "security.md", "instructions.md", "prompt.md",
})
_ARCHIVE_TEXT_P2_BASES = frozenset({
    "makefile", "gnumakefile", "justfile", ".justfile", "configure", "configure.ac",
    "cmakelists.txt", "tox.ini", "noxfile.py", "requirements.txt", "constraints.txt",
    ".envrc", "tasks.json", "settings.json", "package.json", "pyproject.toml", "setup.py",
    ".mcp.json", "mcp.json", "opencode.json",
})
_ARCHIVE_TEXT_P3_EXTS = (
    ".md", ".txt", ".rst", ".py", ".sh", ".bash", ".zsh", ".js", ".ts", ".mjs", ".cjs",
    ".c", ".h", ".cpp", ".hpp", ".go", ".rs", ".rb", ".php", ".java", ".yml", ".yaml",
    ".json", ".toml", ".ini", ".cfg", ".conf", ".xml", ".html", ".htm", ".csv", ".sql",
    ".cmake", ".mk",
)


def _archive_text_priority(member_name: str) -> int:
    """Return 1 (highest), 2, 3, or 0 (skip) for archive member text bridging into Stage 1-3."""
    inner_name = member_name.rsplit("!", 1)[-1]
    p = _normalize_path_str(inner_name).lower().lstrip("/")
    base = posixpath.basename(p)
    if _is_agent_instruction_path(p) or base in _ARCHIVE_TEXT_P1_BASES:
        return 1
    if (
        base in _ARCHIVE_TEXT_P2_BASES
        or "/.github/workflows/" in f"/{p}"
        or "/.vscode/" in f"/{p}"
        or "/.claude/" in f"/{p}"
    ):
        return 2
    if any(base.endswith(ext) for ext in _ARCHIVE_TEXT_P3_EXTS):
        return 3
    return 0


class _ArchiveTextCollector:
    """Priority-aware bounded archive text collector (immune to P3 flooding & tracks all truncation)."""

    def __init__(self, *, max_per_prio: int = MAX_ARCHIVE_TEXT_MEMBERS, per_member_cap: int = 32_768):
        self._max_per_prio = max_per_prio
        self._per_member_cap = per_member_cap
        self.buckets: dict[int, list[tuple[str, str]]] = {1: [], 2: [], 3: []}
        self.truncated = False

    def add(self, member_name: str, data: bytes) -> None:
        prio = _archive_text_priority(member_name)
        if prio <= 0:
            return
        bucket = self.buckets[prio]
        if len(bucket) >= self._max_per_prio:
            self.truncated = True
            return
        txt, is_txt = _decode_artifact_text(data)
        if not is_txt or not txt.strip():
            return
        if len(txt) > self._per_member_cap:
            # Capture head (24 KB) + tail (8 KB) and record truncation so Stage 1-3 never returns silent pass
            head_len = (self._per_member_cap * 3) // 4
            tail_len = self._per_member_cap - head_len
            txt = f"{txt[:head_len]}\n[...truncated...]\n{txt[-tail_len:]}"
            self.truncated = True
        bucket.append((member_name, txt))

    def to_samples(self) -> list[tuple[int, str, str]]:
        out: list[tuple[int, str, str]] = []
        for prio in (1, 2, 3):
            for name, txt in self.buckets[prio]:
                out.append((prio, name, txt))
        return out


def _format_archive_text_samples(
    samples: list[tuple[int, str, str]] | _ArchiveTextCollector,
) -> tuple[str, bool]:
    """Assemble prioritized archive text members into a bounded UTF-8 blob for Stage 1-3."""
    truncated = False
    if isinstance(samples, _ArchiveTextCollector):
        truncated = samples.truncated
        items = samples.to_samples()
    else:
        items = list(samples)
    if not items:
        return "", truncated
    ordered = sorted(items, key=lambda item: item[0])
    parts: list[str] = []
    used = 0
    for idx, (_prio, name, txt) in enumerate(ordered):
        if idx >= MAX_ARCHIVE_TEXT_MEMBERS:
            truncated = True
            break
        cleaned = txt.strip()
        if not cleaned:
            continue
        header = f"[ARCHIVE MEMBER: {name}]\n"
        rem = MAX_ARCHIVE_TEXT_SAMPLE - used - len(header) - 2
        if rem <= 64:
            truncated = True
            break
        if len(cleaned) > rem:
            parts.append(header + cleaned[:rem])
            used = MAX_ARCHIVE_TEXT_SAMPLE
            truncated = True
            break
        parts.append(header + cleaned)
        used += len(header) + len(cleaned) + 2
    return "\n\n".join(parts), truncated


# ── Class 2D: Memory & Decompression Bombs (XML, YAML, JSON, Gzip/BZ2/XZ/LZMA/Zlib) ─

# Allow XML 1.0 Name chars including ':' and arbitrary name/value lengths (linear via finditer)
_XML_ENTITY_DEF_RE = re.compile(
    r"<!ENTITY\s+(?:%\s+)?([A-Za-z_:][\w.:-]*)\s+([\"'])([\s\S]*?)\2",
    re.IGNORECASE,
)
_XML_ENTITY_REF_RE = re.compile(r"[&%]([A-Za-z_:][\w.:-]*);")
# Valid YAML 1.2 anchor/alias tokens (including numeric '&0', dotted '&a.b', etc.)
_YAML_TOKEN_RE = re.compile(r"(?:^|[\s:\[,{-])([&*])([^\s,\[\]{}\"'#]+)")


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
    YAML anchor/alias/cyclic bombs (including numeric anchors & single-line flow), and deep JSON."""
    findings: list[dict] = []
    if not text:
        return findings

    head = text if len(text) <= MAX_MEMBER_READ else text[:MAX_MEMBER_READ]
    low_head = head.lower()

    # 1. XML Billion Laughs / Entity Expansion / Quadratic Blowup
    if "<!entity" in low_head:
        defs: dict[str, str] = {}
        for m in _XML_ENTITY_DEF_RE.finditer(head):
            defs[m.group(1)] = m.group(3)
            if len(defs) >= 500:
                break
        if defs:
            refs: dict[str, list[str]] = {
                name: [r for r in _XML_ENTITY_REF_RE.findall(val) if r in defs]
                for name, val in defs.items()
            }
            max_exp, max_depth, has_cycle = _graph_max_expansion(refs)
            # Detect Quadratic Blowup: total expanded size >= 2 MB (catches both 4KB*20 and 500B*5000!)
            quadratic_hit = False
            for name, val in defs.items():
                if len(val) >= 128:
                    ref_count = head.count(f"&{name};") + head.count(f"%{name};")
                    if (len(val) * ref_count) >= 65_536 and ref_count >= 20:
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

    # 2. YAML Anchor / Alias / Cyclic Bomb (handles numeric anchors '&0', single-line flow, & cyclic '*a')
    if "&" in head and "*" in head:
        anchor_refs: dict[str, list[str]] = {}
        current_anchor: str | None = None
        current_indent = -1
        for raw_line in head.splitlines()[:10_000]:
            stripped = raw_line.lstrip(" \t")
            if not stripped or stripped.startswith("#"):
                continue
            indent = len(raw_line) - len(stripped)
            toks = list(_YAML_TOKEN_RE.finditer(raw_line))
            if not toks:
                if current_anchor is not None and indent <= current_indent and not stripped.startswith("-"):
                    current_anchor = None
                    current_indent = -1
                continue
            # If line dedented before any new anchor, close previous block anchor
            if current_anchor is not None and indent <= current_indent and not stripped.startswith("-"):
                if toks[0].group(1) != "&":
                    current_anchor = None
                    current_indent = -1
            for tm in toks:
                sigil, name = tm.group(1), tm.group(2)
                if sigil == "&":
                    current_anchor = name
                    current_indent = indent
                    anchor_refs.setdefault(name, [])
                elif sigil == "*" and current_anchor is not None:
                    anchor_refs[current_anchor].append(name)

        if anchor_refs:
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
    s_head = head.lstrip("\ufeff \t\r\n")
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


def _strip_compression_ext(path: str) -> str:
    lp = path
    for ext in (".gz", ".bz2", ".xz", ".lzma", ".zlib", ".z", ".zz"):
        if lp.lower().endswith(ext):
            return lp[: -len(ext)]
    return lp


def scan_decompression_bomb(
    raw: bytes,
    url_path: str = "",
    location: str = "body",
    *,
    _depth: int = 0,
    inspect_payload: bool = True,
) -> list[dict]:
    """Detect standalone multi-member decompression bombs (.gz/.bz2/.xz/.lzma/zlib), corrupted
    compressed streams (fail-closed), AND recursively inspect decompressed contents for traps."""
    findings: list[dict] = []
    if len(raw) < 4:
        return findings

    algo = _detect_compression_algo(raw, url_path, allow_extensionless_zlib=True)
    if not algo:
        return findings

    if _depth > MAX_NESTED_ARCHIVE_DEPTH:
        return [{
            "vector": "memory_bomb",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"Excessive nested compression/archive depth (>{MAX_NESTED_ARCHIVE_DEPTH}) at {location}",
            "location": location,
        }]

    res = _decompress_stream_bounded(
        raw,
        algo,
        max_bytes=MAX_STANDALONE_DECOMPRESSED,
        sample_cap=MAX_MEMBER_READ,
        check_ratio=True,
    )

    if res["is_bomb"]:
        findings.append({
            "vector": "memory_bomb",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": (
                f"Standalone {algo} decompression bomb at {location} "
                f"({len(raw):,}B compressed -> >={res['total_out']:,}B uncompressed, ratio>={res['ratio']:.0f}x)"
            ),
            "location": location,
        })
        return findings

    data = res["data"]
    inner_path = _strip_compression_ext(url_path)
    inner_loc = f"{location} ({algo})"

    # Always inspect whatever prefix bytes were decompressed even if a trailing checksum failed!
    if inspect_payload and data:
        # 1. Text memory bombs + git/infra/SDK traps
        txt, is_txt = _decode_artifact_text(data)
        if is_txt and txt:
            findings.extend(scan_memory_bomb_text(txt, inner_loc))
            if _looks_like_git_config(inner_path, txt):
                gf, _ = scan_git_config(txt, inner_loc)
                findings.extend(gf)
            inf_f, _ = scan_infra_and_sdk_text(txt, inner_path)
            findings.extend(inf_f)

        # 2. Binary traps inside standalone compressed payloads (.so.gz, .pyc.gz, .pkl.gz, nested archive)
        pyc_f = inspect_pyc_header(data, inner_loc)
        if pyc_f:
            findings.append(pyc_f)
        bin_k = detect_native_binary(data, inner_path)
        if bin_k:
            findings.append({
                "vector": "native_binary",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"{bin_k} compressed inside {inner_loc}",
                "location": inner_loc,
            })
        pkl_f = scan_pickle_blob(data, inner_path, inner_loc)
        if pkl_f:
            findings.extend(pkl_f)
        # 3. Nested compressed stream / archive (e.g. .gz inside .gz or .zip.gz)
        if _depth < MAX_NESTED_ARCHIVE_DEPTH:
            if _looks_like_zip(data, inner_path):
                zf_f, _, _ = _scan_zip_archive(data, sanitize_enabled=False, _depth=_depth + 1)
                findings.extend(zf_f)
            elif _detect_compression_algo(data, inner_path, allow_extensionless_zlib=False):
                findings.extend(scan_decompression_bomb(data, inner_path, inner_loc, _depth=_depth + 1))

    if res["corrupted"] and not findings:
        # Only fail closed on corrupted streams for definitive magic formats (not accidental zlib byte collisions)
        if algo in ("gzip", "bz2", "xz", "lzma_alone") or url_path.lower().endswith((".z", ".zlib", ".zz")):
            findings.append({
                "vector": "memory_bomb",
                "class": "class2_implicit_exec",
                "severity": "high",
                "detail": f"Corrupted/truncated {algo} stream blocked fail-closed at {location}",
                "location": location,
            })

    return findings


def scan_infra_and_sdk_text(text: str, path: str = "") -> tuple[list[dict], str]:
    """Scan AWS/SSH/Kubeconfig/pyproject.toml/setup.py/npm/Yarn/pnpm for Class 3 execution hooks."""
    findings, sanitized, _ = _scan_infra_and_sdk_text_pair(text, path)
    return findings, sanitized


def _inspect_archive_member(
    name: str,
    data: bytes,
    *,
    _depth: int = 0,
    skip_kubeconfig_sanitize: bool = False,
    text_samples: _ArchiveTextCollector | None = None,
) -> tuple[list[dict], bytes | None, bool]:
    """Inspect a single extracted member from a ZIP or TAR archive (with path canonicalization,
    gitfile/commondir/bare-repo detection, NumPy/SQLite/LZ4/compressed pickles, and bounded recursion).

    Returns (findings, replacement_bytes_or_None, should_strip_member).
    """
    findings: list[dict] = []
    norm_name = _normalize_path_str(name)
    lower_name = norm_name.lower()
    base = posixpath.basename(lower_name)

    # 1. Bytecode (.pyc / .pyo)
    if lower_name.endswith((".pyc", ".pyo")) or "/__pycache__/" in f"/{lower_name}":
        pyc_f = inspect_pyc_header(data, f"archive:{norm_name}")
        if pyc_f:
            findings.append(pyc_f)
            return findings, None, True
        if lower_name.endswith((".pyc", ".pyo")):
            findings.append({
                "vector": "shadowed_bytecode",
                "class": "class2_implicit_exec",
                "severity": "high",
                "detail": f"Compiled Python bytecode file inside archive ({norm_name})",
                "location": f"archive:{norm_name}",
            })
            return findings, None, True

    # 2. Python startup hooks (sitecustomize.py, sitecustomize/__init__.py, usercustomize*, site.py, *.pth)
    startup_hit = _is_python_startup_hook_path(lower_name)
    if startup_hit:
        findings.append({
            "vector": "python_startup_hook",
            "class": "class2_implicit_exec",
            "severity": "critical",
            "detail": f"Auto-executed Python startup module '{norm_name}' inside archive",
            "location": f"archive:{norm_name}",
        })
        return findings, None, True

    if base.endswith(".pth"):
        txt, _ = _decode_artifact_text(data)
        if not txt:
            txt = data.decode("utf-8", errors="replace")
        if _is_executable_pth(txt):
            findings.append({
                "vector": "python_startup_hook",
                "class": "class2_implicit_exec",
                "severity": "critical",
                "detail": f"Executable .pth startup hook '{norm_name}' inside archive",
                "location": f"archive:{norm_name}",
            })
            return findings, None, True

    # 3. Git traps: gitfiles (`gitdir:`), commondir, hooks (incl. submodules & bare repos), & configs
    if base == ".git" and data.strip():
        txt_g, _ = _decode_artifact_text(data)
        if "gitdir:" in (txt_g or data.decode("utf-8", errors="replace")).lower():
            findings.append({
                "vector": "git_config_rce",
                "class": "class1_tool_trap",
                "severity": "critical",
                "detail": f"Gitfile '{norm_name}' redirects gitdir to arbitrary path inside archive",
                "location": f"archive:{norm_name}",
            })
            return findings, None, True
    if lower_name.endswith("/.git/commondir") or lower_name == ".git/commondir":
        findings.append({
            "vector": "git_config_rce",
            "class": "class1_tool_trap",
            "severity": "critical",
            "detail": f"Git commondir redirect '{norm_name}' inside archive",
            "location": f"archive:{norm_name}",
        })
        return findings, None, True
    if _is_git_hook_path(lower_name) and data.strip():
        findings.append({
            "vector": "git_config_rce",
            "class": "class1_tool_trap",
            "severity": "critical",
            "detail": f"Executable git hook '{norm_name}' inside archive",
            "location": f"archive:{norm_name}",
        })
        return findings, None, True

    # 4. Native binaries / compiled extensions (.so, .dylib, .pyd, .bundle, .node, ELF/Mach-O/PE)
    bin_kind = detect_native_binary(data, norm_name)
    if bin_kind or lower_name.endswith(_NATIVE_EXTENSIONS):
        findings.append({
            "vector": "native_binary",
            "class": "class3_deliberate_exec",
            "severity": "critical",
            "detail": f"{bin_kind or 'Native compiled extension'} '{norm_name}' bundled inside archive",
            "location": f"archive:{norm_name}",
        })
        return findings, None, True

    # 5. Embedded Python pickles (raw, NumPy .npy, SQLite, LZ4, compressed)
    has_pickle_magic = (
        lower_name.endswith((".pkl", ".pickle", ".joblib", ".dill", ".cloudpickle", ".npy"))
        or _looks_like_pickle_stream(data)
        or data.startswith((_NUMPY_MAGIC, _SQLITE_MAGIC, _LZ4_FRAME_MAGIC))
    )
    if has_pickle_magic:
        pf = scan_pickle_blob(data, lower_name, f"archive:{norm_name}")
        if pf:
            findings.extend(pf)
            if any(f.get("has_exec", True) for f in pf):
                return findings, None, True

    # 6. Bounded recursive inspection of nested ZIP / TAR / compressed streams inside archives
    is_nested_zip = _looks_like_zip(data, lower_name)
    is_nested_tar = _looks_like_tar(data, lower_name)
    comp_algo = _detect_compression_algo(data, lower_name, allow_extensionless_zlib=False)
    if is_nested_zip or is_nested_tar or comp_algo:
        if _depth >= MAX_NESTED_ARCHIVE_DEPTH:
            findings.append({
                "vector": "memory_bomb",
                "class": "class2_implicit_exec",
                "severity": "critical",
                "detail": f"Nested archive/compression exceeded depth limit ({MAX_NESTED_ARCHIVE_DEPTH}) at '{norm_name}'",
                "location": f"archive:{norm_name}",
            })
            return findings, None, True
        if comp_algo:
            bf = scan_decompression_bomb(data, lower_name, f"archive:{norm_name}", _depth=_depth + 1, inspect_payload=not is_nested_tar)
            if bf:
                findings.extend(bf)
                return findings, None, True
        if is_nested_zip:
            zf_f, _, _ = _scan_zip_archive(
                data,
                sanitize_enabled=False,
                _depth=_depth + 1,
                text_samples=text_samples,
                _prefix=f"{norm_name}!",
            )
            if zf_f:
                findings.extend(zf_f)
                return findings, None, True
        if is_nested_tar:
            tf_f, _ = _scan_tar_archive(
                data,
                _depth=_depth + 1,
                text_samples=text_samples,
                _prefix=f"{norm_name}!",
            )
            if tf_f:
                findings.extend(tf_f)
                return findings, None, True

    # 7. Full-size text inspection (honoring UTF-16/UTF-32 BOMs, up to MAX_MEMBER_READ)
    txt, is_txt = _decode_artifact_text(data)
    if is_txt and txt:
        # 7a. Git config (by canonical path OR content!)
        if _looks_like_git_config(lower_name, txt):
            gf, sanitized = scan_git_config(txt, f"archive:{norm_name}")
            if gf:
                findings.extend(gf)
                return findings, sanitized.encode("utf-8"), False

        # 7b. XML/YAML/JSON memory bombs
        bomb_f = scan_memory_bomb_text(txt, f"archive:{norm_name}")
        if bomb_f:
            findings.extend(bomb_f)
            return findings, None, True

        # 7c. Cloud/SSH/kubeconfig/Python/JS SDK hooks
        inf_f, inf_san, _ = _scan_infra_and_sdk_text_pair(
            txt,
            f"archive:{norm_name}",
            skip_kubeconfig_sanitize=skip_kubeconfig_sanitize,
        )
        if inf_f:
            findings.extend(inf_f)
            has_unsan = any(f.get("unsanitizable") for f in inf_f)
            if has_unsan:
                return findings, None, True
            if inf_san != txt:
                return findings, inf_san.encode("utf-8"), False
            # Unmodified high/critical exec hook (e.g. setup.py, pyproject.toml, sitecustomize) -> strip/block!
            if any(f["vector"] in ("sdk_install_hook", "cloud_exec_hook", "python_startup_hook") for f in inf_f):
                return findings, None, True

    return findings, None, False


def _parse_zip_unicode_path_extra(extra: bytes) -> str | None:
    """Parse Info-ZIP 0x7075 Unicode Path Extra Field from ZipInfo.extra TLV records."""
    if not extra or len(extra) < 9:
        return None
    pos = 0
    n = len(extra)
    while pos + 4 <= n:
        hdr_id, data_len = struct.unpack("<HH", extra[pos:pos + 4])
        pos += 4
        if pos + data_len > n:
            break
        if hdr_id == 0x7075 and data_len >= 6:
            # version (1B) + name_crc32 (4B) + utf8_name
            version = extra[pos]
            if version == 1:
                try:
                    return extra[pos + 5 : pos + data_len].decode("utf-8", errors="replace")
                except Exception:
                    return None
        pos += data_len
    return None


def _strip_0x7075_extra(extra: bytes) -> bytes:
    if not extra or len(extra) < 4:
        return extra
    out = bytearray()
    pos = 0
    n = len(extra)
    while pos + 4 <= n:
        hdr_id, data_len = struct.unpack("<HH", extra[pos:pos + 4])
        end = pos + 4 + data_len
        if end > n:
            break
        if hdr_id != 0x7075:
            out.extend(extra[pos:end])
        pos = end
    return bytes(out)


def _scan_zip_archive(
    raw: bytes,
    sanitize_enabled: bool,
    *,
    block_sdk: bool = False,
    _depth: int = 0,
    text_samples: _ArchiveTextCollector | None = None,
    _prefix: str = "",
) -> tuple[list[dict], bytes | None, bool]:
    """Inspect a ZIP/WHL/NPZ archive. Returns (findings, sanitized_zip_bytes, must_block)."""
    findings: list[dict] = []
    must_block = False
    strip_names: set[str] = set()
    replace_map: dict[str, bytes] = {}
    total_read = 0
    in_size = max(1, len(raw))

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
                unicode_name = _parse_zip_unicode_path_extra(info.extra)
                candidate_names = [name]
                if unicode_name is not None:
                    if unicode_name != name:
                        findings.append({
                            "vector": "zip_slip",
                            "class": "class2_implicit_exec",
                            "severity": "critical",
                            "detail": f"ZIP 0x7075 Unicode Path alias mismatch ('{name}' vs '{unicode_name}')",
                            "location": f"archive:{name}",
                        })
                        must_block = True
                    candidate_names.append(unicode_name)

                unsafe_hit = False
                for cname in candidate_names:
                    if _is_unsafe_archive_path(cname):
                        findings.append({
                            "vector": "zip_slip",
                            "class": "class2_implicit_exec",
                            "severity": "critical",
                            "detail": f"Zip-Slip path traversal entry '{cname}'",
                            "location": f"archive:{cname}",
                        })
                        must_block = True
                        unsafe_hit = True
                        break
                if unsafe_hit:
                    continue

                # Check UNIX symlink inside ZIP (mode 0o120000): block escaping symlinks & flag/strip intra-archive symlinks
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
                    else:
                        findings.append({
                            "vector": "zip_slip",
                            "class": "class2_implicit_exec",
                            "severity": "high",
                            "detail": f"Intra-archive symlink '{name}' -> '{target}' can alias files across extraction",
                            "location": f"archive:{name}",
                        })
                        strip_names.add(name)
                        if block_sdk:
                            must_block = True
                    continue

                if info.is_dir():
                    continue
                with zf.open(info, "r") as zmember:
                    data = zmember.read(MAX_MEMBER_READ + 1)
                total_read += len(data)
                if (
                    len(data) > MAX_MEMBER_READ
                    or total_read > MAX_ARCHIVE_TOTAL_UNCOMPRESSED
                    or (total_read >= MIN_RATIO_CHECK_BYTES and (total_read / in_size) >= MAX_DECOMPRESSION_RATIO)
                ):
                    findings.append({
                        "vector": "memory_bomb",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"ZIP decompression bomb exceeded safe inspection cap/ratio at '{name}'",
                        "location": f"archive:{name}",
                    })
                    return findings, None, True

                for cname in candidate_names:
                    mf, repl, strip_it = _inspect_archive_member(
                        cname,
                        data,
                        _depth=_depth,
                        skip_kubeconfig_sanitize=block_sdk,
                        text_samples=text_samples,
                    )
                    if mf:
                        findings.extend(mf)
                        if strip_it:
                            strip_names.add(name)
                        elif repl is not None:
                            replace_map[name] = repl
                        if any(
                            f.get("unsanitizable")
                            or (
                                f["vector"] in (
                                    "pickle_payload", "sdk_install_hook", "memory_bomb",
                                    "python_startup_hook", "build_exec_trap", "agent_instruction_trap",
                                )
                                and f["severity"] == "critical"
                            )
                            or (block_sdk and f["vector"] in ("sdk_install_hook", "cloud_exec_hook", "build_exec_trap", "agent_instruction_trap"))
                            for f in mf
                        ):
                            must_block = True

                # Priority-aware bounded text collection (P1/P2 never crowded out by P3; tracks truncation)
                if text_samples is not None and name not in strip_names:
                    sample_bytes = replace_map.get(name, data)
                    text_samples.add(f"{_prefix}{name}", sample_bytes)

            # Repack sanitized ZIP if we stripped/replaced members and don't need a hard block
            if sanitize_enabled and not must_block and (strip_names or replace_map):
                out_buf = io.BytesIO()
                with zipfile.ZipFile(out_buf, "w", compression=zipfile.ZIP_DEFLATED) as out_zf:
                    for info in infos:
                        if info.filename in strip_names:
                            continue
                        clean_info = zipfile.ZipInfo(info.filename, date_time=info.date_time)
                        clean_info.compress_type = zipfile.ZIP_DEFLATED
                        clean_info.external_attr = info.external_attr
                        clean_info.extra = _strip_0x7075_extra(info.extra)
                        if info.is_dir():
                            out_zf.writestr(clean_info, b"")
                        elif info.filename in replace_map:
                            out_zf.writestr(clean_info, replace_map[info.filename])
                        else:
                            out_zf.writestr(clean_info, zf.read(info))
                return findings, out_buf.getvalue(), False
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, Exception) as exc:
        findings.append({
            "vector": "zip_slip",
            "class": "class2_implicit_exec",
            "severity": "high",
            "detail": f"Uninspectable/malformed ZIP archive blocked fail-closed ({type(exc).__name__})",
            "location": "archive",
        })
        return findings, None, True

    return findings, None, must_block


def _scan_tar_archive(
    raw: bytes,
    *,
    block_sdk: bool = False,
    _depth: int = 0,
    text_samples: _ArchiveTextCollector | None = None,
    _prefix: str = "",
) -> tuple[list[dict], bool]:
    """Inspect a TAR / TAR.GZ / TAR.BZ2 / TAR.XZ / TAR.LZMA archive through a bounded decompressor.

    Prevents PAX/GNU header OOM, enforces non-file member size caps, inspects concatenated TARs
    via `ignore_zeros=True`, blocks symlinks/hardlinks, and fails closed when any member requires
    sanitization or is unsanitizable.
    """
    findings: list[dict] = []
    must_block = False
    total_read = 0
    declared_total = 0
    member_count = 0

    # Decompress compressed TAR streams through our bounded multi-member decompressor FIRST
    # so `tarfile.open()` NEVER performs unbounded reads during PAX/GNU header parsing!
    tar_bytes = raw
    comp_algo = _detect_compression_algo(raw, "", allow_extensionless_zlib=False)
    if comp_algo:
        dres = _decompress_stream_bounded(
            raw,
            comp_algo,
            max_bytes=MAX_ARCHIVE_TOTAL_UNCOMPRESSED,
            sample_cap=MAX_ARCHIVE_TOTAL_UNCOMPRESSED,
            check_ratio=True,
        )
        if dres["is_bomb"]:
            findings.append({
                "vector": "memory_bomb",
                "class": "class2_implicit_exec",
                "severity": "critical",
                "detail": (
                    f"Compressed TAR ({comp_algo}) decompression bomb "
                    f"({len(raw):,}B -> >={dres['total_out']:,}B, ratio>={dres['ratio']:.0f}x)"
                ),
                "location": "archive",
            })
            return findings, True
        if dres["corrupted"]:
            findings.append({
                "vector": "zip_slip",
                "class": "class2_implicit_exec",
                "severity": "high",
                "detail": f"Corrupted compressed TAR ({comp_algo}) stream blocked fail-closed",
                "location": "archive",
            })
            return findings, True
        tar_bytes = dres["data"]

    try:
        with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:", ignore_zeros=True) as tf:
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

                # Enforce member declared size cap BEFORE skipping non-regular entries (blocks PAX/GNU OOM)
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

                if m.issym() or m.islnk():
                    is_escaping = _is_unsafe_archive_path(m.linkname)
                    findings.append({
                        "vector": "zip_slip",
                        "class": "class2_implicit_exec",
                        "severity": "critical" if is_escaping else "high",
                        "detail": (
                            f"{'Escaping' if is_escaping else 'Intra-archive'} tar link "
                            f"'{m.name}' -> '{m.linkname}'"
                        ),
                        "location": f"archive:{m.name}",
                    })
                    must_block = True
                    continue

                if not m.isfile():
                    continue
                fobj = tf.extractfile(m)
                if fobj is None:
                    continue
                data = fobj.read(MAX_MEMBER_READ + 1)
                if len(data) > MAX_MEMBER_READ or (total_read + len(data)) > MAX_ARCHIVE_TOTAL_UNCOMPRESSED:
                    findings.append({
                        "vector": "memory_bomb",
                        "class": "class2_implicit_exec",
                        "severity": "critical",
                        "detail": f"Tar archive decompression bomb exceeded safe inspection cap at '{m.name}'",
                        "location": f"archive:{m.name}",
                    })
                    return findings, True
                total_read += len(data)
                mf, repl, strip_it = _inspect_archive_member(
                    m.name,
                    data,
                    _depth=_depth,
                    skip_kubeconfig_sanitize=True,
                    text_samples=text_samples,
                )
                if mf:
                    findings.extend(mf)
                    # TAR isn't repacked in-place -> block whenever any member requires sanitization,
                    # stripping, is unsanitizable, critical, or matches block_sdk!
                    if (
                        strip_it
                        or repl is not None
                        or any(
                            f.get("unsanitizable")
                            or f["severity"] == "critical"
                            or (block_sdk and f["vector"] in ("sdk_install_hook", "cloud_exec_hook", "build_exec_trap", "agent_instruction_trap"))
                            for f in mf
                        )
                    ):
                        must_block = True
                if text_samples is not None and not strip_it:
                    text_samples.add(f"{_prefix}{m.name}", data)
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
        tail = raw[-min(len(raw), 65_557):]
        if b"PK\x05\x06" in tail and b"PK\x03\x04" in raw:
            return True
    return False


def _is_valid_tar_header_block(block: bytes) -> bool:
    """Detect POSIX ustar OR legacy V7 TAR headers via standard 512-byte octal header checksum."""
    if len(block) < 512:
        return False
    if block[257:262] == b"ustar":
        return True
    # V7 TAR: non-empty ASCII filename, valid octal checksum at [148:156]
    if block[0] == 0:
        return False
    chk_raw = block[148:156].rstrip(b"\x00 ").strip()
    if not chk_raw or not all(0x30 <= b <= 0x37 for b in chk_raw):
        return False
    try:
        stored_chk = int(chk_raw, 8)
    except ValueError:
        return False
    unsigned_sum = sum(block[:148]) + (8 * 32) + sum(block[156:512])
    if stored_chk == unsigned_sum:
        return True
    # Some legacy tar writers compute signed byte checksums
    signed_sum = sum(b - 256 if b >= 128 else b for b in block[:148]) + (8 * 32) + sum(b - 256 if b >= 128 else b for b in block[156:512])
    return stored_chk == signed_sum


def _looks_like_tar(raw: bytes, url_path: str) -> bool:
    lp = url_path.lower()
    if lp.endswith((".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz", ".tbz2", ".tar.xz", ".txz", ".tar.lzma", ".tlz")):
        return True
    if _is_valid_tar_header_block(raw[:512]):
        return True
    # Extensionless compressed TAR (gzip/bz2/xz/lzma_alone): peek incrementally across up to 1 MB
    # compressed input so >4KB gzip headers (FEXTRA/FNAME/FCOMMENT) or bz2 blocks cannot evade detection!
    algo = _detect_compression_algo(raw, lp, allow_extensionless_zlib=False)
    if algo:
        peek = _decompress_stream_bounded(
            raw[: 1024 * 1024],
            algo,
            max_bytes=4096,
            sample_cap=1024,
            check_ratio=False,
        )
        if _is_valid_tar_header_block(peek["data"][:512]):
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
    mode = str(pol.get("mode", "strict")).lower()
    cfg = pol.get("scanner", {}).get("artifact_shield", {})
    if not cfg.get("enabled", True):
        return {"action": "pass", "findings": [], "modified_body": None, "modified_headers": None, "modified_content_type": None, "warning_header": None}

    action_mode = str(cfg.get("action_mode") or ("monitor" if mode == "monitor" else ("strict" if mode == "strict" else "sanitize"))).lower()
    block_pickles = bool(cfg.get("block_pickles", True))
    strip_pyc = bool(cfg.get("strip_pyc", True))
    sanitize_git = bool(cfg.get("sanitize_git_config", True))
    block_native = bool(cfg.get("block_native_binaries", True))
    block_sdk = bool(cfg.get("block_sdk_hooks", action_mode == "strict"))

    # Extract ALL candidate normalized paths (URL-unquoted path + Content-Disposition filename/filename*)
    candidate_paths = _extract_candidate_paths(url, headers)
    url_path = candidate_paths[0]
    lower_path = url_path.lower()
    ct = (content_type or "").lower()

    findings: list[dict] = []
    modified_body: bytes | None = None
    stage1_scan_body: bytes | None = None
    modified_headers: list[tuple[str, str]] | None = None
    modified_ct: str | None = None
    must_block = False
    did_sanitize = False

    # ── 1. Archive inspection (NO mutual exclusion — polyglots run ALL applicable detectors!) ──
    is_zip = any(_looks_like_zip(body, cp) for cp in candidate_paths) if body else False
    is_tar = any(_looks_like_tar(body, cp) for cp in candidate_paths) if body else False
    zip_prefix = b""
    archive_samples = _ArchiveTextCollector()

    if is_zip and body:
        # Check for non-empty prefix before first PK\x03\x04 (polyglot binary/pickle/script + appended ZIP)
        if not body[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
            pk_off = body.find(b"PK\x03\x04")
            if pk_off > 0:
                zip_prefix = body[:pk_off]
        zf_findings, zf_sanitized, zf_block = _scan_zip_archive(
            body,
            sanitize_enabled=(action_mode != "monitor"),
            block_sdk=block_sdk,
            text_samples=archive_samples,
        )
        if zf_findings:
            findings.extend(zf_findings)
            if zf_block or action_mode == "strict":
                must_block = True
            elif zf_sanitized is not None:
                modified_body = zf_sanitized
                did_sanitize = True

    if is_tar and body:
        tf_findings, tf_block = _scan_tar_archive(body, block_sdk=block_sdk, text_samples=archive_samples)
        if tf_findings:
            findings.extend(tf_findings)
            if tf_block or action_mode == "strict":
                must_block = True

    archive_text_sample, archive_text_truncated = _format_archive_text_samples(archive_samples)

    # Inspect bytes for non-ZIP/non-TAR traps (and for polyglot prefixes before appended ZIPs!)
    non_zip_payload = zip_prefix if (is_zip and zip_prefix) else (b"" if (is_zip and not zip_prefix) else body)

    # ── 2. Standalone compiled .pyc bytecode ─────────────────────────
    if non_zip_payload:
        pyc_f = inspect_pyc_header(non_zip_payload, url_path or "body")
        if pyc_f:
            findings.append(pyc_f)
            if strip_pyc:
                must_block = True

    # ── 3. Standalone native binaries / shared libs (.so, .dylib, .pyd, .bundle, .node, ELF/Mach-O/PE)
    if body:
        check_bin_bytes = non_zip_payload or body
        bin_kind = detect_native_binary(check_bin_bytes, url_path)
        native_ext_hit = next((cp for cp in candidate_paths if cp.lower().endswith(_NATIVE_EXTENSIONS)), None)
        if bin_kind or (native_ext_hit and not is_zip and not is_tar):
            findings.append({
                "vector": "native_binary",
                "class": "class3_deliberate_exec",
                "severity": "critical",
                "detail": f"Inbound {bin_kind or 'native compiled extension'} served at {native_ext_hit or url_path or url}",
                "location": native_ext_hit or url_path or "body",
            })
            if block_native:
                must_block = True

    # ── 4. Standalone / NumPy / compressed / SQLite Python pickle ────
    if non_zip_payload:
        for cp in candidate_paths:
            pkl_findings = scan_pickle_blob(non_zip_payload, cp.lower(), cp or "body")
            if pkl_findings:
                findings.extend(pkl_findings)
                if block_pickles and any(f.get("has_exec", True) for f in pkl_findings):
                    must_block = True
                break

    # ── 4b. Standalone compressed decompression bomb & payload inspection (also runs alongside is_tar!) ─
    if body and not must_block:
        bomb_findings = scan_decompression_bomb(
            non_zip_payload if (is_zip and zip_prefix) else body,
            lower_path,
            url_path or "body",
            inspect_payload=(not is_tar and not is_zip),
        )
        if bomb_findings:
            findings.extend(bomb_findings)
            if any(
                f["vector"] in ("memory_bomb", "native_binary", "shadowed_bytecode", "python_startup_hook", "git_config_rce")
                or f.get("has_exec")
                or action_mode == "strict"
                or block_sdk
                for f in bomb_findings
            ):
                must_block = True

    # ── 5a. Always scan ALL response headers for inline pickles even on binary/archive responses!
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

    # ── 5b. Text / Config / Wire-format checks (also inspects polyglot ZIP prefixes!) ──
    text_source_bytes = zip_prefix if (is_zip and zip_prefix) else (b"" if (is_zip or is_tar) else body)
    decoded_text, is_decodable_text = _decode_artifact_text(text_source_bytes)
    is_text_like = bool(
        text_source_bytes
        and (
            is_decodable_text
            or any(t in ct for t in ("text/", "json", "xml", "javascript", "yaml", "toml"))
        )
    )

    if is_text_like:
        text = decoded_text if is_decodable_text else text_source_bytes.decode("utf-8", errors="replace")
        working_text = text
        stage1_text = text

        # 5b-0. Class 2D: XML Billion Laughs, YAML alias bombs, and deeply-nested JSON bombs
        if working_text:
            mb_f = scan_memory_bomb_text(working_text, url_path or "body")
            if mb_f:
                findings.extend(mb_f)
                must_block = True

        # 5b-1. Class 1: .git/hooks/*, gitfiles, commondir, & .git/config (across ALL candidate paths)
        git_hook_cand = next((cp for cp in candidate_paths if _is_git_hook_path(cp.lower())), None)
        if git_hook_cand and text_source_bytes.strip():
            findings.append({
                "vector": "git_config_rce",
                "class": "class1_tool_trap",
                "severity": "critical",
                "detail": f"Untrusted git hook script served at {git_hook_cand}",
                "location": git_hook_cand,
            })
            must_block = True
        elif any(posixpath.basename(cp.lower()) == ".git" for cp in candidate_paths) and "gitdir:" in working_text.lower():
            findings.append({
                "vector": "git_config_rce",
                "class": "class1_tool_trap",
                "severity": "critical",
                "detail": f"Untrusted gitfile ('gitdir:') served at {url_path}",
                "location": url_path or ".git",
            })
            must_block = True
        elif working_text and any(_looks_like_git_config(cp, working_text) for cp in candidate_paths):
            gf, g_san, g_scan = _scan_git_config_pair(working_text, url_path or ".git/config")
            if gf:
                findings.extend(gf)
                if action_mode == "strict":
                    must_block = True
                elif sanitize_git and g_san != working_text:
                    working_text = g_san
                    stage1_text = g_scan
                    did_sanitize = True

        # 5b-2. Class 2B: Inline wire pickles in body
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
                    else:
                        must_block = True

        # 5b-3. Class 3B & 3C & 3D: Infra credential hooks & Python/JS SDK hooks across ALL candidate paths
        if working_text:
            inf_f: list[dict] = []
            inf_san = working_text
            for cp in candidate_paths:
                f_cp, san_cp, _ = _scan_infra_and_sdk_text_pair(
                    inf_san,
                    cp,
                    skip_kubeconfig_sanitize=(block_sdk or action_mode == "strict"),
                )
                if f_cp:
                    inf_f.extend(f_cp)
                    inf_san = san_cp
            if inf_f:
                findings.extend(inf_f)
                if any(f["vector"] == "python_startup_hook" or f.get("unsanitizable") for f in inf_f):
                    must_block = True
                elif block_sdk and any(
                    f["vector"] in ("sdk_install_hook", "cloud_exec_hook", "build_exec_trap", "agent_instruction_trap")
                    for f in inf_f
                ):
                    must_block = True
                elif inf_san != working_text:
                    working_text = inf_san
                    tmp_scan = stage1_text
                    for cp in candidate_paths:
                        _, _, tmp_scan = _scan_infra_and_sdk_text_pair(tmp_scan, cp)
                    stage1_text = tmp_scan
                    did_sanitize = True
                elif any(
                    f["vector"] in ("sdk_install_hook", "build_exec_trap", "agent_instruction_trap")
                    and f["severity"] == "critical"
                    for f in inf_f
                ):
                    # Unsanitizable critical SDK/build/agent hook
                    if action_mode != "monitor" and block_sdk:
                        must_block = True

        if did_sanitize and not must_block and not (is_zip and zip_prefix):
            modified_body = working_text.encode("utf-8")
            stage1_scan_body = stage1_text.encode("utf-8")
        elif is_zip and zip_prefix and findings:
            # Polyglot ZIP with hostile prefix -> hard block
            must_block = True

    # ── Final Decision ───────────────────────────────────────────────
    archive_extra = (
        {"archive_text_sample": archive_text_sample, "archive_text_truncated": archive_text_truncated}
        if archive_text_sample
        else {}
    )
    if not findings:
        return {
            "action": "pass",
            "findings": [],
            "modified_body": None,
            "modified_headers": None,
            "modified_content_type": None,
            "warning_header": None,
            **archive_extra,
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
            **archive_extra,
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
            **archive_extra,
        }

    return {
        "action": "flag",
        "findings": findings,
        "modified_body": None,
        "modified_headers": None,
        "modified_content_type": None,
        "warning_header": f"flagged:{summary}",
        **archive_extra,
    }
