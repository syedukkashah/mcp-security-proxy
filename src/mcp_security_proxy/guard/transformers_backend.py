"""PyTorch + ``transformers`` backend, CPU, FP32 (plan section 4.3). Imported lazily.

``torch`` and ``transformers`` are imported inside ``load_transformers_backend`` only, so the
base install, CI and the deterministic mode never load them. Loading is local-only: a directory
path, ``local_files_only=True``, safetensors weights only, ``trust_remote_code=False``. The model
class is chosen from a fixed table by the profile's architecture (never from repository code).

Load-time fidelity checks, each a fixed ``GuardUnavailableError``: the config's architecture and
class count, the label names when the profile knows them, and the tokenizer's special tokens
(exactly CLS before and SEP after the content, as the publishers' reference code adds them).
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path
from typing import Any

from mcp_security_proxy.core import GuardUnavailableError
from mcp_security_proxy.guard.profiles import Profile
from mcp_security_proxy.guard.runtime import MSG_SPECIALS, ModelBackend

__all__ = ["TransformersBackend", "derive_special_tokens", "load_transformers_backend"]

MSG_NO_RUNTIME = "the guard runtime is not installed (install the [guard] extra)"
MSG_ARCHITECTURE = "guard model architecture does not match the profile"
MSG_LABELS = "guard model labels do not match the profile"
_PROBE = "special token probe"
_UNLIMITED = 10**12


class TransformersBackend(ModelBackend):
    def __init__(
        self, torch: Any, tokenizer: Any, model: Any, prefix: list[int], suffix: list[int]
    ):
        self._torch = torch
        self._tokenizer = tokenizer
        self._model = model
        self._prefix = prefix
        self._suffix = suffix

    def tokenize(self, text: str) -> list[int]:
        encoded = self._tokenizer(
            text,
            add_special_tokens=False,
            truncation=False,
            return_attention_mask=False,
            return_token_type_ids=False,
        )
        return [int(token) for token in encoded["input_ids"]]

    def special_tokens(self) -> tuple[list[int], list[int]]:
        return list(self._prefix), list(self._suffix)

    def logits(self, input_ids: Sequence[int]) -> Sequence[float]:
        torch = self._torch
        with torch.inference_mode():
            ids = torch.tensor([list(input_ids)], dtype=torch.long)
            output = self._model(input_ids=ids, attention_mask=torch.ones_like(ids))
            return [float(value) for value in output.logits[0].float().tolist()]


def derive_special_tokens(tokenizer: Any) -> tuple[list[int], list[int]]:
    """The tokens the tokenizer's own template adds, required to be exactly [CLS] … [SEP]."""
    plain = [int(t) for t in tokenizer(_PROBE, add_special_tokens=False)["input_ids"]]
    full = [int(t) for t in tokenizer(_PROBE, add_special_tokens=True)["input_ids"]]
    for start in range(len(full) - len(plain) + 1):
        if plain and full[start : start + len(plain)] == plain:
            prefix, suffix = full[:start], full[start + len(plain) :]
            break
    else:
        raise GuardUnavailableError(MSG_SPECIALS)
    if prefix != [tokenizer.cls_token_id] or suffix != [tokenizer.sep_token_id]:
        raise GuardUnavailableError(MSG_SPECIALS)
    return prefix, suffix


def _check_config(config: Any, profile: Profile) -> None:
    if list(getattr(config, "architectures", None) or []) != [profile.architecture]:
        raise GuardUnavailableError(MSG_ARCHITECTURE)
    if int(config.num_labels) != profile.num_labels:
        raise GuardUnavailableError(MSG_LABELS)
    if profile.labels is not None:
        id2label = {int(key): str(value) for key, value in dict(config.id2label).items()}
        if [id2label.get(index) for index in range(profile.num_labels)] != list(profile.labels):
            raise GuardUnavailableError(MSG_LABELS)


def load_transformers_backend(profile: Profile, directory: Path) -> TransformersBackend:
    """Load the profile's model from ``directory`` (offline). Slow: run it on the warm-up thread."""
    try:
        import torch
        import transformers
    except ImportError:
        raise GuardUnavailableError(MSG_NO_RUNTIME) from None
    classes = {
        "DebertaV2ForSequenceClassification": transformers.DebertaV2ForSequenceClassification,
        "ModernBertForSequenceClassification": transformers.ModernBertForSequenceClassification,
    }
    model_class = classes.get(profile.architecture)
    if model_class is None:
        raise GuardUnavailableError(MSG_ARCHITECTURE)
    local = {"local_files_only": True, "trust_remote_code": False}
    config = transformers.AutoConfig.from_pretrained(str(directory), **local)
    _check_config(config, profile)
    tokenizer = transformers.AutoTokenizer.from_pretrained(str(directory), **local)
    tokenizer.model_max_length = _UNLIMITED  # windows are planned by the profile, never truncated
    options: dict[str, Any] = {**local, "use_safetensors": True, "dtype": torch.float32}
    if profile.attn_implementation is not None:
        options["attn_implementation"] = profile.attn_implementation
    model = model_class.from_pretrained(str(directory), config=config, **options)
    model.eval()
    if hasattr(model.config, "reference_compile"):
        model.config.reference_compile = False  # ModernBERT: no torch.compile (as inference.py)
    prefix, suffix = derive_special_tokens(tokenizer)
    return TransformersBackend(torch, tokenizer, model, prefix, suffix)
