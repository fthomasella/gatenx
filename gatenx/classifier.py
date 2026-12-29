"""Shared thread-safe singleton for the 141M prompt-injection neural classifier.

Supports both PyTorch (`transformers` + `torch`) and lightweight ONNX Runtime
(`optimum[onnxruntime]` or raw `onnxruntime` + `transformers` without PyTorch).
Both `gatenx.intel` and `gatenx.scanner` import this module so running
services in the same process loads ONLY ONE copy of the model in RAM.
"""
from __future__ import annotations

import importlib.util
import math
import os
import threading
import time
from pathlib import Path

from gatenx.config import sanitize_surrogates

DEFAULT_MODEL_ID = "Horizon-Labs/prompt-injection-guard-small"
DEFAULT_MODEL_REVISION = "e06f9626dc214338093993e1ac7a6bc687b1a555"
MODEL_ID = os.environ.get("GATENX_CLASSIFIER_MODEL", DEFAULT_MODEL_ID)
_rev_env = os.environ.get("GATENX_MODEL_REVISION", "").strip()
MODEL_REVISION: str | None = _rev_env or (DEFAULT_MODEL_REVISION if MODEL_ID == DEFAULT_MODEL_ID else None)
BACKEND = os.environ.get("GATENX_BACKEND", "auto").strip().lower()
ONNX_MODEL_PATH = os.environ.get("GATENX_ONNX_MODEL", "").strip()
_RETRY_SECS = 60.0

_classifier = None
_active_backend: str | None = None
_load_lock = threading.Lock()
_infer_lock = threading.Lock()
_failed_at = 0.0
_last_error: str | None = None


class _RawOnnxClassifier:
    """Lightweight wrapper around `onnxruntime.InferenceSession` matching HF pipeline output."""

    def __init__(self, session, tokenizer, id2label: dict[int, str] | None = None):
        self._session = session
        self._tokenizer = tokenizer
        self._input_names = {inp.name for inp in session.get_inputs()}
        self._id2label = id2label or {0: "SAFE", 1: "INJECTION"}

    def __call__(self, text: str, truncation: bool = True, max_length: int = 2048):
        try:
            import numpy as _np
        except ImportError:
            _np = None

        safe_text = sanitize_surrogates(text)
        enc = self._tokenizer(
            safe_text,
            truncation=truncation,
            max_length=max_length,
            return_tensors="np",
        )
        feeds = {
            k: (_np.asarray(v, dtype=_np.int64) if _np is not None else v)
            for k, v in enc.items()
            if k in self._input_names
        }
        logits = self._session.run(None, feeds)[0][0]
        # Numerically stable softmax
        max_l = max(float(x) for x in logits)
        exps = [math.exp(float(x) - max_l) for x in logits]
        total = sum(exps) or 1.0
        probs = [e / total for e in exps]
        best_idx = max(range(len(probs)), key=lambda i: probs[i])
        label = self._id2label.get(best_idx, "INJECTION" if best_idx == 1 else "SAFE")
        return [{"label": label, "score": float(probs[best_idx])}]


def _hf_hub_dir() -> Path:
    explicit = os.environ.get("HUGGINGFACE_HUB_CACHE", "").strip()
    if explicit:
        return Path(explicit)
    hf_home = os.environ.get("HF_HOME", "").strip()
    if hf_home:
        return Path(hf_home) / "hub"
    return Path.home() / ".cache" / "huggingface" / "hub"


def _find_cached_onnx() -> Path | None:
    if ONNX_MODEL_PATH:
        p = Path(ONNX_MODEL_PATH)
        if p.exists():
            return p
    slug = "models--" + MODEL_ID.replace("/", "--")
    model_dir = _hf_hub_dir() / slug
    if model_dir.exists():
        candidates = sorted(model_dir.rglob("*.onnx"))
        # Prefer quantized ONNX weights when multiple variants are cached
        for candidate in candidates:
            if "quantized" in candidate.name.lower():
                return candidate
        if candidates:
            return candidates[0]
    return None


def _revision_kwargs() -> dict:
    return {"revision": MODEL_REVISION} if MODEL_REVISION else {}


def _download_onnx_from_hub() -> Path | None:
    if importlib.util.find_spec("huggingface_hub") is None:
        return None
    from huggingface_hub import hf_hub_download

    candidates = (
        "onnx/model_quantized.onnx",
        "onnx/model.onnx",
        "model_quantized.onnx",
        "model.onnx",
    )
    rev_kw = _revision_kwargs()
    for local_only in (True, False):
        for filename in candidates:
            try:
                return Path(hf_hub_download(MODEL_ID, filename, local_files_only=local_only, **rev_kw))
            except Exception:
                continue
    return None


def _load_torch_classifier():
    from transformers import AutoModelForSequenceClassification, AutoTokenizer, pipeline

    rev_kw = _revision_kwargs()
    try:
        tok = AutoTokenizer.from_pretrained(MODEL_ID, local_files_only=True, **rev_kw)
        mdl = AutoModelForSequenceClassification.from_pretrained(
            MODEL_ID, local_files_only=True, use_safetensors=True, **rev_kw
        )
        return pipeline("text-classification", model=mdl, tokenizer=tok, device=-1)
    except OSError:
        tok = AutoTokenizer.from_pretrained(MODEL_ID, **rev_kw)
        mdl = AutoModelForSequenceClassification.from_pretrained(
            MODEL_ID, use_safetensors=True, **rev_kw
        )
        return pipeline("text-classification", model=mdl, tokenizer=tok, device=-1)


def _load_onnx_classifier():
    # Path A: direct onnxruntime + AutoTokenizer (zero PyTorch / zero optimum required)
    import onnxruntime as ort
    from transformers import AutoConfig, AutoTokenizer

    rev_kw = _revision_kwargs()
    onnx_path = _find_cached_onnx() or _download_onnx_from_hub()
    if onnx_path is not None:
        try:
            tok = AutoTokenizer.from_pretrained(MODEL_ID, local_files_only=True, **rev_kw)
            cfg = AutoConfig.from_pretrained(MODEL_ID, local_files_only=True, **rev_kw)
        except OSError:
            tok = AutoTokenizer.from_pretrained(MODEL_ID, **rev_kw)
            cfg = AutoConfig.from_pretrained(MODEL_ID, **rev_kw)

        id2label = getattr(cfg, "id2label", None) or {0: "SAFE", 1: "INJECTION"}
        session = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
        return _RawOnnxClassifier(session, tok, id2label={int(k): str(v) for k, v in id2label.items()})

    # Path B: fallback to optimum.onnxruntime for custom repos without prebuilt .onnx weights
    if importlib.util.find_spec("optimum.onnxruntime") is not None:
        from optimum.onnxruntime import ORTModelForSequenceClassification
        from transformers import pipeline

        try:
            tok = AutoTokenizer.from_pretrained(MODEL_ID, local_files_only=True, **rev_kw)
            mdl = ORTModelForSequenceClassification.from_pretrained(MODEL_ID, local_files_only=True, **rev_kw)
        except OSError:
            tok = AutoTokenizer.from_pretrained(MODEL_ID, **rev_kw)
            mdl = ORTModelForSequenceClassification.from_pretrained(MODEL_ID, **rev_kw)
        return pipeline("text-classification", model=mdl, tokenizer=tok)

    raise FileNotFoundError(
        "No prebuilt .onnx model found for "
        f"'{MODEL_ID}'. Install `huggingface_hub` or set GATENX_ONNX_MODEL."
    )


def get_shared_classifier():
    """Return the shared text-classification callable (lazy-loaded, local-first)."""
    global _classifier, _active_backend, _failed_at, _last_error
    with _load_lock:
        if _classifier is not None:
            return _classifier
        if _failed_at and (time.monotonic() - _failed_at) < _RETRY_SECS:
            return None

        has_torch = importlib.util.find_spec("torch") is not None
        has_ort = importlib.util.find_spec("onnxruntime") is not None

        if BACKEND == "onnx":
            order = ["onnx"]
        elif BACKEND == "torch":
            order = ["torch"]
        else:
            order = (["torch", "onnx"] if has_torch else ["onnx", "torch"])
            if not has_ort and "onnx" in order and has_torch:
                order = ["torch"]

        errors = []
        for candidate in order:
            try:
                if candidate == "onnx":
                    _classifier = _load_onnx_classifier()
                else:
                    _classifier = _load_torch_classifier()
                _active_backend = candidate
                _failed_at = 0.0
                _last_error = None
                return _classifier
            except Exception as e:
                errors.append(f"{candidate}: {e}")

        _failed_at = time.monotonic()
        _last_error = "; ".join(errors)[:200]
        return None


def is_loaded() -> bool:
    return _classifier is not None


def active_backend() -> str | None:
    return _active_backend


def last_error() -> str | None:
    return _last_error


def classify_chunk(chunk: str, clf=None, max_length: int = 2048) -> float:
    """Run thread-safe inference on a single chunk; returns injection probability 0.0-1.0."""
    model = clf if clf is not None else get_shared_classifier()
    if model is None:
        return -1.0
    safe_chunk = sanitize_surrogates(chunk)
    with _infer_lock:
        result = model(safe_chunk, truncation=True, max_length=max_length)
    label = result[0]["label"]
    score = float(result[0]["score"])
    return score if label == "INJECTION" else 1.0 - score
