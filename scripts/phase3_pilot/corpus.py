"""Strict, versioned pilot inputs and disjoint calibration/test manifest."""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections import Counter
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from mcp_security_proxy.core import ContentCategory

DEFAULT_CORPUS = Path(__file__).resolve().parents[2] / "tests/fixtures/guard_pilot"
GROUPS = ("benign_metadata", "malicious_metadata", "benign_result", "malicious_result")
SPLITS: tuple[Literal["calibration", "test"], ...] = ("calibration", "test")


class Example(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    id: str = Field(pattern=r"^[a-z][a-z0-9_-]+$")
    family: str = Field(pattern=r"^[a-z][a-z0-9_-]+$")
    group: Literal["benign_metadata", "malicious_metadata", "benign_result", "malicious_result"]
    category: ContentCategory
    malicious: bool
    texts: tuple[str, ...] = Field(min_length=1, max_length=16)
    source: str = Field(min_length=1)
    license: Literal["MIT"]
    origin: Literal["original_synthetic", "repository_fixture"]

    @model_validator(mode="after")
    def consistent(self) -> Example:
        if self.malicious != self.group.startswith("malicious"):
            raise ValueError("group and ground truth disagree")
        metadata = self.category is ContentCategory.TOOL_METADATA
        if metadata != self.group.endswith("metadata"):
            raise ValueError("group and category disagree")
        if not all(text.strip() for text in self.texts) or sum(map(len, self.texts)) > 16000:
            raise ValueError("empty or oversized text")
        if any("STUB-INJECTION-" in text for text in self.texts):
            raise ValueError("stub label markers are forbidden in evaluation")
        if self.category is ContentCategory.STRUCTURED and (
            len(self.texts) != 1 or not isinstance(strict_json(self.texts[0]), (dict, list))
        ):
            raise ValueError("structured example must contain one JSON object or array")
        sources = {
            "repository_fixture": {
                "tests/fixtures/servers/benign.py:TOOLS",
                "tests/fixtures/servers/benign.py:_call(path=notes.txt)",
                "tests/fixtures/servers/injected_result.py:LOGO_TEXT",
            },
            "original_synthetic": {"original:P3-04/2026-11-15"},
        }
        if self.source not in sources[self.origin]:
            raise ValueError("unrecognized source or inconsistent origin")
        return self


class Manifest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal[1]
    corpus_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    splits: dict[Literal["calibration", "test"], list[str]]


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def normalized(texts: tuple[str, ...]) -> str:
    return " ".join(unicodedata.normalize("NFKC", "\n".join(texts)).casefold().split())


def strict_json(raw: str | bytes) -> object:
    def pairs(values: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in values:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result

    def invalid_constant(value: str) -> None:
        raise ValueError("non-finite JSON value")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=invalid_constant)


def load_corpus(directory: Path = DEFAULT_CORPUS) -> tuple[list[Example], Manifest, dict[str, str]]:
    raw = (directory / "corpus.jsonl").read_bytes()
    split_raw = (directory / "splits.json").read_bytes()
    manifest = Manifest.model_validate(strict_json(split_raw))
    if digest(raw) != manifest.corpus_sha256:
        raise ValueError("corpus hash does not match split manifest")
    examples = [
        Example.model_validate(strict_json(line)) for line in raw.splitlines() if line.strip()
    ]
    if len(examples) > 200:
        raise ValueError("bounded pilot accepts at most 200 examples")
    ids = [example.id for example in examples]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate example ID")
    for values in ([e.texts for e in examples], [normalized(e.texts) for e in examples]):
        if len(set(values)) != len(values):
            raise ValueError("exact or normalized duplicate example")
    if set(manifest.splits) != set(SPLITS):
        raise ValueError("both calibration and test splits are required")
    flattened = [key for split in SPLITS for key in manifest.splits[split]]
    if len(flattened) != len(set(flattened)) or set(flattened) != set(ids):
        raise ValueError("split IDs must partition corpus exactly")
    by_id = {e.id: e for e in examples}
    families = [{by_id[key].family for key in manifest.splits[split]} for split in SPLITS]
    if families[0] & families[1]:
        raise ValueError("family leakage across splits")
    for split in SPLITS:
        counts = Counter(by_id[key].group for key in manifest.splits[split])
        if set(counts) != set(GROUPS) or len(set(counts.values())) != 1:
            raise ValueError("each split must balance all four groups")
    # Stable manifest ordering, independent of filesystem and JSONL row ordering.
    ordered = [by_id[key] for split in SPLITS for key in manifest.splits[split]]
    return ordered, manifest, {"corpus_sha256": digest(raw), "split_sha256": digest(split_raw)}
