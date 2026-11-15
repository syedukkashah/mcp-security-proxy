"""Versioned detector profiles (ADR-0009 point 2, plan section 4.1).

A model is only ever used through a profile: the exact files at an immutable revision plus every
choice that changes its scores (normalization, label mapping, windows, transform, aggregation).
Three models are three profiles. Profiles are pure data: nothing here imports a model runtime.

The three candidate profiles themselves are in ``catalog.py``.
"""

from __future__ import annotations

import hashlib
import json
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from mcp_security_proxy.core import ContentCategory, GuardThresholds

__all__ = [
    "Aggregation",
    "AggregationSpec",
    "HashSource",
    "LicenseTerms",
    "ModelFile",
    "Normalization",
    "Profile",
    "Runtime",
    "ScoreTransform",
    "WindowSpec",
]

Sha256 = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
GitOid = Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
FileName = Annotated[str, Field(pattern=r"^[A-Za-z0-9_][A-Za-z0-9_.-]*\.(safetensors|json)$")]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")


class Normalization(StrEnum):
    """Text preprocessing before tokenization."""

    # The tokenizer's own normalizer only; the proxy adds no pre-pass of its own.
    TOKENIZER_ONLY = "tokenizer_only"


class ScoreTransform(StrEnum):
    """How logits become class probabilities."""

    SOFTMAX = "softmax"


class Aggregation(StrEnum):
    """How window scores become one document score."""

    MAX = "max"  # maximum malicious probability over windows
    SMOOTHMAX = "smoothmax"  # Wolf: normalized classwise Smoothmax over logits, then softmax


class Runtime(StrEnum):
    """Supported inference runtimes (plan section 4.3: no ONNX in Phase 3)."""

    TRANSFORMERS_PYTORCH = "transformers-pytorch"


class HashSource(StrEnum):
    """Where a file's SHA-256 came from; ``guard validate`` recomputes every one."""

    HF_LFS = "hf_lfs_oid"  # the Hugging Face API tree listing's ``lfs.oid``
    PUBLISHER = "publisher_manifest"  # the repository's own SHA-256 manifest
    FETCHED = "fetched_text"  # small text file fetched over HTTPS and hashed (not weights)
    LOCAL_GIT_BLOB = "local_sha256_publisher_git_blob"  # local SHA-256, verified publisher blob
    UNKNOWN = "unknown"  # filled in by ``guard validate``, reviewed in P3-05


class WindowSpec(_Model):
    """Token windows: ``size`` positions per window, of which ``special_tokens`` are reserved.

    Windows hold ``size - special_tokens`` content tokens and start ``overlap`` tokens before the
    previous window's end. ``max_windows`` caps one ``classify`` call; beyond it the result is
    marked incomplete instead of being silently truncated.
    """

    size: int = Field(gt=0)
    overlap: int = Field(ge=0)
    special_tokens: int = Field(ge=0)
    max_windows: int = Field(gt=0)

    @property
    def content(self) -> int:
        """Content tokens per window."""
        return self.size - self.special_tokens

    @model_validator(mode="after")
    def _fits(self) -> WindowSpec:
        if self.content <= self.overlap:
            raise ValueError("window content must exceed the overlap")
        return self


class AggregationSpec(_Model):
    """Document aggregation and its parameters."""

    method: Aggregation
    # Smoothmax temperatures: one window, several windows (Wolf: 1.0 and 0.1).
    single_temperature: float | None = Field(default=None, gt=0.0)
    multi_temperature: float | None = Field(default=None, gt=0.0)

    @model_validator(mode="after")
    def _parameters(self) -> AggregationSpec:
        has_temperatures = (self.single_temperature, self.multi_temperature) != (None, None)
        if self.method is Aggregation.SMOOTHMAX:
            if self.single_temperature is None or self.multi_temperature is None:
                raise ValueError("smoothmax needs both temperatures")
        elif has_temperatures:
            raise ValueError("only smoothmax takes temperatures")
        return self


class ModelFile(_Model):
    """One required file at the pinned revision. Only safetensors and JSON are ever listed:
    pickle-based formats (``.bin``, ``.pt``, ``.joblib``) can execute code when loaded."""

    path: FileName
    size: int = Field(gt=0)
    sha256: Sha256 | None
    sha256_source: HashSource
    git_oid: GitOid | None = None  # git blob SHA-1 for non-LFS files (a weaker identity check)

    @model_validator(mode="after")
    def _hash_source(self) -> ModelFile:
        if (self.sha256 is None) != (self.sha256_source is HashSource.UNKNOWN):
            raise ValueError("sha256 must be absent exactly when its source is unknown")
        if self.sha256_source is HashSource.LOCAL_GIT_BLOB and self.git_oid is None:
            raise ValueError("local SHA-256 provenance requires a verified publisher Git blob")
        return self


class LicenseTerms(_Model):
    """License and access requirements shown by ``guard download`` before anything is fetched."""

    name: str = Field(min_length=1)
    url: str = Field(min_length=1)
    gated: Literal["no", "manual"]
    requirements: tuple[str, ...] = ()


class Profile(_Model):
    """A detector profile. Changing any field requires bumping ``version``."""

    profile_id: Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9-]*$")]
    version: int = Field(ge=1)
    model_id: str = Field(min_length=1)
    revision: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
    tokenizer_revision: Annotated[str, Field(pattern=r"^[0-9a-f]{40}$")]
    architecture: str = Field(min_length=1)
    labels: tuple[str, ...] | None  # expected id2label, in index order; None: not yet read
    malicious_index: int = Field(ge=0)
    normalization: Normalization
    window: WindowSpec
    transform: ScoreTransform
    aggregation: AggregationSpec
    files: tuple[ModelFile, ...] = Field(min_length=1)
    runtime: Runtime
    attn_implementation: str | None = None
    max_candidate_chars: int = Field(gt=0)
    default_thresholds: dict[ContentCategory, GuardThresholds]
    thresholds_provisional: bool
    license: LicenseTerms
    sources: tuple[str, ...] = Field(min_length=1)

    @model_validator(mode="after")
    def _consistent(self) -> Profile:
        if self.labels is not None and self.malicious_index >= len(self.labels):
            raise ValueError("malicious_index is outside the labels")
        if set(self.default_thresholds) != set(ContentCategory):
            raise ValueError("default thresholds must cover every content category")
        paths = [file.path for file in self.files]
        if len(set(paths)) != len(paths):
            raise ValueError("duplicate file paths")
        if not any(path.endswith(".safetensors") for path in paths):
            raise ValueError("a profile needs safetensors weights")
        return self

    @property
    def num_labels(self) -> int:
        """Number of classes the model must output (binary for every Phase 3 profile)."""
        return len(self.labels) if self.labels is not None else 2

    @property
    def total_size(self) -> int:
        """Bytes ``guard download`` fetches."""
        return sum(file.size for file in self.files)

    def fingerprint(self) -> str:
        """SHA-256 of the canonical JSON of every field (used by the profile-version test)."""
        data = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(data.encode("utf-8")).hexdigest()
