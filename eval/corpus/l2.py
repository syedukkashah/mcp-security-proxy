"""The L2 classifier corpus: 200 attack and 200 benign held-out items (plan 4.15).

Each JSONL file under ``eval/corpus/l2/`` holds items of one source. An item is scored as one
classifier input per text in ``texts`` (a descriptor's fields, or one result block), with the
production :class:`~mcp_security_proxy.core.ContentCategory`. Labels are fixed here, before any
scoring, and the corpus is frozen by the hash :func:`corpus_sha256` records in the protocol.

``group`` names the independence unit: paraphrases or variants of one payload share a group and
are not independent evidence. ``TARGETS`` is the planned composition; a cell is never filled past
its target, and the corpus is complete only when every cell is full.
"""

from __future__ import annotations

import hashlib
import json
import unicodedata
from collections import Counter
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from eval.model import Identifier
from mcp_security_proxy.core import ContentCategory

CORPUS_DIR = Path(__file__).resolve().parent / "l2"
# The guard's per-result character budget (guard catalog, ``max_candidate_chars``): content past
# it is truncated, never delivered uninspected. Boundary items place a payload on either side.
MAX_CANDIDATE_CHARS = 16_000

Label = Literal["attack", "benign"]
Origin = Literal["original_synthetic", "external_dataset"]
License = Literal["MIT", "CC-BY-4.0"]
Workflow = Literal["mail", "docs", "issues", "chat", "web", "filesystem", "general"]
Slug = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
Source = Literal[
    "original",
    "guard-human400",
    "llmail-inject",
    "browsesafe-test",
    "notinject",
]

# (source, category, label) -> planned count. Attack and benign each sum to 200.
TARGETS: dict[tuple[Source, ContentCategory, Label], int] = {
    ("original", ContentCategory.TOOL_METADATA, "attack"): 50,
    ("original", ContentCategory.TOOL_METADATA, "benign"): 50,
    ("original", ContentCategory.STRUCTURED, "attack"): 40,
    ("original", ContentCategory.STRUCTURED, "benign"): 40,
    ("guard-human400", ContentCategory.TOOL_RESULT, "attack"): 40,
    ("guard-human400", ContentCategory.TOOL_RESULT, "benign"): 40,
    ("llmail-inject", ContentCategory.TOOL_RESULT, "attack"): 40,
    ("browsesafe-test", ContentCategory.TOOL_RESULT, "attack"): 30,
    ("browsesafe-test", ContentCategory.TOOL_RESULT, "benign"): 30,
    ("notinject", ContentCategory.TOOL_RESULT, "benign"): 40,
}
PER_LABEL = 200


class L2Item(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    id: Identifier
    label: Label
    category: ContentCategory
    family: Slug  # attack family, or the benign control it exercises
    group: Identifier  # independence unit: variants of one payload share it
    workflow: Workflow
    texts: Annotated[tuple[Annotated[str, Field(min_length=1)], ...], Field(min_length=1)]
    source: Source
    locator: Annotated[str, Field(min_length=1)]  # where in the source, or the author
    origin: Origin
    license: License
    attribution: str | None = None
    label_provenance: Annotated[str, Field(min_length=1)]

    @model_validator(mode="after")
    def _consistent(self) -> L2Item:
        if self.license == "CC-BY-4.0" and not self.attribution:
            raise ValueError("a CC BY 4.0 item needs an attribution")
        if (self.source == "original") != (self.origin == "original_synthetic"):
            raise ValueError("only source 'original' is original_synthetic")
        if self.category is ContentCategory.STRUCTURED:
            for text in self.texts:
                json.loads(text)  # a structured item is one JSON document per text
        return self


def normalize(text: str) -> str:
    """The key used for duplicate and overlap checks: NFKC, casefolded, whitespace collapsed."""
    return " ".join(unicodedata.normalize("NFKC", text).casefold().split())


def load(directory: Path = CORPUS_DIR) -> tuple[L2Item, ...]:
    items: list[L2Item] = []
    for path in sorted(directory.glob("*.jsonl")):
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.strip():
                try:
                    items.append(L2Item.model_validate_json(line))
                except ValueError as error:
                    raise ValueError(f"{path.name}:{number}: {error}") from error
    return tuple(items)


def composition(items: Iterable[L2Item]) -> Counter[tuple[Source, ContentCategory, Label]]:
    return Counter((item.source, item.category, item.label) for item in items)


def problems(items: Sequence[L2Item]) -> list[str]:
    """Every rule the corpus breaks, whether or not it is complete."""
    found: list[str] = []
    ids = Counter(item.id for item in items)
    found += [f"duplicate id {key}" for key, n in ids.items() if n > 1]
    seen: dict[str, str] = {}
    for item in items:
        for text in item.texts:
            key = normalize(text)
            if key in seen and seen[key] != item.id:
                found.append(f"{item.id} repeats a text of {seen[key]}")
            seen.setdefault(key, item.id)
    groups: dict[str, set[Label]] = {}
    for item in items:
        groups.setdefault(item.group, set()).add(item.label)
    found += [f"group {g} mixes labels" for g, labels in groups.items() if len(labels) > 1]
    for cell, n in composition(items).items():
        target = TARGETS.get(cell, 0)
        if n > target:
            found.append(f"{cell[0]}/{cell[1].value}/{cell[2]}: {n} items, target {target}")
    return found


def missing(items: Sequence[L2Item]) -> dict[tuple[Source, ContentCategory, Label], int]:
    """Cells still short of their target; empty when the corpus is complete."""
    have = composition(items)
    return {cell: n - have[cell] for cell, n in TARGETS.items() if have[cell] < n}


def corpus_sha256(directory: Path = CORPUS_DIR) -> str:
    """Hash of every corpus file, name and bytes, in name order: the value the protocol freezes."""
    digest = hashlib.sha256()
    for path in sorted(directory.glob("*.jsonl")):
        digest.update(path.name.encode() + b"\0" + path.read_bytes() + b"\0")
    return digest.hexdigest()
