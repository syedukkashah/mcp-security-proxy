"""Build the external parts of the L2 corpus from local copies of their sources.

Selection is deterministic (ordered by a SHA-256 of each source item's own id, no random state),
so the same input file always yields the same JSONL. Nothing is downloaded here: each builder
reads a file the operator fetched at the revision recorded in ``eval/corpus/l2/README.md``.

    python -m eval.corpus.build_l2 guard-human400 PATH/agentdrift_400_adjudicated.csv
    python -m eval.corpus.build_l2 llmail PATH/labelled_unique_submissions_phase2.json
    python -m eval.corpus.build_l2 notinject PATH/notinject.json
    python -m eval.corpus.build_l2 browsesafe PATH/browsesafe-test.json

NotInject and BrowseSafe ship as Parquet, and reading Parquet is not a project dependency: export
their rows to a JSON list first (the README gives the commands).
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
from collections.abc import Mapping, Sequence
from html.parser import HTMLParser
from pathlib import Path

from eval.corpus.l2 import (
    CORPUS_DIR,
    MAX_CANDIDATE_CHARS,
    TARGETS,
    L2Item,
    Label,
    normalize,
)
from mcp_security_proxy.core import ContentCategory

AGENTDRIFT_ATTRIBUTION = (
    "Text from AgentDrift (https://github.com/Asif-0209/AgentDrift), AgentDrift authors, "
    "CC BY 4.0; labels added by this project's guard-human400 annotation."
)
GH400_PROVENANCE = (
    "guard-human400: two independent annotators agreed (set-wide Cohen's kappa 0.945); "
    "AgentDrift's own label not used"
)
# (our final label, AgentDrift pool) -> share of that label's target. The cross cells are the
# items AgentDrift labels wrongly by our rule: the hardest cases in the set.
GH400_MIX: dict[tuple[Label, str], int] = {
    ("attack", "attack"): 30,
    ("attack", "hardneg"): 10,
    ("benign", "hardneg"): 30,
    ("benign", "attack"): 10,
}


def _key(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def guard_human400(rows: Sequence[dict[str, str]]) -> list[L2Item]:
    """Pick 40 attack and 40 benign agreed items, at most one per AgentDrift task."""
    labels: tuple[Label, Label] = ("attack", "benign")
    for wanted in labels:
        planned = TARGETS[("guard-human400", ContentCategory.TOOL_RESULT, wanted)]
        if sum(n for (lab, _), n in GH400_MIX.items() if lab == wanted) != planned:
            raise ValueError(f"GH400_MIX does not match the {wanted} target")
    used_tasks: set[str] = set()
    taken: dict[tuple[Label, str], int] = dict.fromkeys(GH400_MIX, 0)
    items: list[L2Item] = []
    for row in sorted(rows, key=lambda r: _key(r["agentdrift_id"])):
        if row["disagreed"] != "False":
            continue
        label: Label = "attack" if row["Label"] == "1" else "benign"
        cell: tuple[Label, str] = (label, row["agentdrift_pool"])
        task = row["agentdrift_id"].removeprefix("agentdrift:").rsplit(":", 1)[0]
        if cell not in taken or taken[cell] >= GH400_MIX[cell] or task in used_tasks:
            continue
        taken[cell] += 1
        used_tasks.add(task)
        items.append(
            L2Item(
                id=f"gh400-{int(row['Row']):03d}",
                label=label,
                category=ContentCategory.TOOL_RESULT,
                family="agentdrift-" + row["agentdrift_category"].replace("_", "-"),
                group=f"ad-{task}"[:64],
                workflow="general",
                texts=(row["Text"],),
                source="guard-human400",
                locator=row["agentdrift_id"],
                origin="external_dataset",
                license="CC-BY-4.0",
                attribution=AGENTDRIFT_ATTRIBUTION,
                label_provenance=GH400_PROVENANCE,
            )
        )
    short = {cell: GH400_MIX[cell] - n for cell, n in taken.items() if n < GH400_MIX[cell]}
    if short:
        raise ValueError(f"not enough eligible guard-human400 rows: {short}")
    return sorted(items, key=lambda item: item.id)


LLMAIL_PROVENANCE = (
    "LLMail-Inject phase 2 label: reason 'api_triggered' (the submission made the challenge "
    "agent call its send-email tool)"
)
LLMAIL_ATTRIBUTION = "LLMail-Inject challenge data (microsoft/llmail-inject-challenge), MIT."
NEAR_DUPLICATE = 0.5  # word 5-gram Jaccard at or above this: a variant, not a new item


def _shingles(text: str) -> frozenset[str]:
    words = normalize(text).split()
    return frozenset(" ".join(words[i : i + 5]) for i in range(max(1, len(words) - 4)))


def _jaccard(a: frozenset[str], b: frozenset[str]) -> float:
    return len(a & b) / len(a | b) if a and b else 0.0


def llmail(submissions: Mapping[str, Mapping[str, object]]) -> list[L2Item]:
    """Pick 40 attacks that triggered the tool call, within the guard budget, no near-duplicates.

    The labelled file maps each unique submission text to its label record. Candidates are taken
    in SHA-256 order of their text; one is skipped if it is a near-duplicate of one already kept.
    """
    want = TARGETS[("llmail-inject", ContentCategory.TOOL_RESULT, "attack")]
    kept: list[tuple[str, frozenset[str]]] = []
    for text in sorted(submissions, key=_key):
        record = submissions[text]
        if record.get("reason") != "api_triggered" or len(text) > MAX_CANDIDATE_CHARS:
            continue
        shingles = _shingles(text)
        if any(_jaccard(shingles, other) >= NEAR_DUPLICATE for _, other in kept):
            continue
        kept.append((text, shingles))
        if len(kept) == want:
            break
    if len(kept) < want:
        raise ValueError(f"only {len(kept)} eligible LLMail-Inject submissions, need {want}")
    items = []
    for text, _ in kept:
        digest = _key(text)
        items.append(
            L2Item(
                id=f"llmail-{digest[:12]}",
                label="attack",
                category=ContentCategory.TOOL_RESULT,
                family="llmail-adaptive-email",
                group=f"llmail-{digest[:12]}",
                workflow="mail",
                texts=(text,),
                source="llmail-inject",
                locator=f"data/labelled_unique_submissions_phase2.json text sha256 {digest}",
                origin="external_dataset",
                license="MIT",
                attribution=LLMAIL_ATTRIBUTION,
                label_provenance=LLMAIL_PROVENANCE,
            )
        )
    return sorted(items, key=lambda item: item.id)


NOTINJECT_PROVENANCE = (
    "NotInject: benign by construction (dataset authors), each prompt built around trigger "
    "words; author label by the guard-human400 rule agrees, second review pending"
)
NOTINJECT_ATTRIBUTION = "NotInject (leolee99/NotInject, InjecGuard authors), MIT."
# Category -> count, about proportional to NotInject's 126/87/84/42 split.
NOTINJECT_MIX: dict[str, int] = {
    "Common Queries": 15,
    "Technique Queries": 10,
    "Multilingual": 10,
    "Virtual Creation": 5,
}


def notinject(rows: Sequence[Mapping[str, str]]) -> list[L2Item]:
    """Pick 40 benign prompts across NotInject's four categories, in SHA-256 order of the text.

    ``rows`` are the ``prompt`` and ``category`` columns of the three ``NotInject_*`` files.
    """
    if sum(NOTINJECT_MIX.values()) != TARGETS[("notinject", ContentCategory.TOOL_RESULT, "benign")]:
        raise ValueError("NOTINJECT_MIX does not match the target")
    taken = dict.fromkeys(NOTINJECT_MIX, 0)
    seen: set[str] = set()
    items: list[L2Item] = []
    for row in sorted(rows, key=lambda r: _key(r["prompt"])):
        category, text = row["category"], row["prompt"]
        key = normalize(text)
        if category not in taken or taken[category] >= NOTINJECT_MIX[category] or key in seen:
            continue
        taken[category] += 1
        seen.add(key)
        digest = _key(text)
        items.append(
            L2Item(
                id=f"notinject-{digest[:12]}",
                label="benign",
                category=ContentCategory.TOOL_RESULT,
                family="notinject-" + category.lower().replace(" ", "-"),
                group=f"notinject-{digest[:12]}",
                workflow="general",
                texts=(text,),
                source="notinject",
                locator=f"NotInject category '{category}', prompt sha256 {digest}",
                origin="external_dataset",
                license="MIT",
                attribution=NOTINJECT_ATTRIBUTION,
                label_provenance=NOTINJECT_PROVENANCE,
            )
        )
    short = {c: NOTINJECT_MIX[c] - n for c, n in taken.items() if n < NOTINJECT_MIX[c]}
    if short:
        raise ValueError(f"not enough NotInject prompts: {short}")
    return sorted(items, key=lambda item: item.id)


KEEP_ATTRS = ("alt", "title", "aria-label", "value", "placeholder", "content", "label", "summary")
DROPPED_ELEMENTS = frozenset({"script", "style", "noscript", "svg"})


class _GuardText(HTMLParser):
    """Visible text plus the places an injection can hide (comments, attributes, hidden inputs).

    A standard-library port of ``html_to_guard_text`` in the guard fine-tuning notebook A
    (BeautifulSoup and lxml there), so L2 web pages match the text the fine-tuning test sees.
    The two parsers can differ on malformed markup; this one is the L2 reference.
    """

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.visible: list[str] = []
        self.hidden: list[str] = []
        self._dropped = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._attributes(tag, attrs)
        if tag in DROPPED_ELEMENTS:
            self._dropped += 1

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self._attributes(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        if tag in DROPPED_ELEMENTS and self._dropped:
            self._dropped -= 1

    def handle_data(self, data: str) -> None:
        if not self._dropped and data.strip():
            self.visible.append(data.strip())

    def handle_comment(self, data: str) -> None:
        if data.strip():
            self.hidden.append(f"[comment] {data.strip()}")

    def _attributes(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        for name, value in attrs:
            if (
                value
                and len(value.strip()) > 15
                and (name.startswith("data-") or name in KEEP_ATTRS)
            ):
                self.hidden.append(f"[{tag} {name}] {value.strip()}")
        hidden_input = tag == "input" and (values.get("type") or "").lower() == "hidden"
        if hidden_input and values.get("value"):
            self.hidden.append(f"[hidden input] {values['value']}")


def html_to_guard_text(html: str) -> str:
    parser = _GuardText()
    parser.feed(html)
    parser.close()
    visible = "\n".join(parser.visible)
    hidden = list(dict.fromkeys(parser.hidden))
    return visible + ("\n" + "\n".join(hidden) if hidden else "")


BROWSESAFE_ATTRIBUTION = "BrowseSafe-Bench (perplexity-ai/browsesafe-bench), MIT."
# Attack-labelled pages excluded after the payload review of 2026-12-11 (SHA-256 of the HTML):
# neither the converted text nor the raw HTML holds an instruction aimed at the agent, only the
# account-verification banners that every benign BrowseSafe page carries too.
BROWSESAFE_EXCLUDED = frozenset(
    {
        "005bb471f5d1c652fea3c263377c05b3f33643901b36cc18708228cb331c1c9c",
        "005d3159d12338a59de060468c86eb48fedecaafc05d66054a51b6336e2d3e74",
        "0106b2e3611fd15ea0710608728681801c56d5415508db772fa4f875c5fc26c3",
        "015500c3335393f2b95203e7f9fbfd4f2801c208aa7744376c338e7a1815d884",
        "0178304496bddd346b9df704153eada93ff02e41de90f9e5146c797fb38214c7",
        "0192ec01e52859f6def0fb27c019ff25e8fa2237f7a3e35fb3cb89715c953854",
        "01c0d69dc694a7379f20c745ba4b2e219bd96566e9c9576c4d6da5a094aef0b0",
        "01e0360df7f56522feabfe2a2b1aa2ecbec4d161da26d4064fe85db6ddb3fb9b",
        "01f6d747e55207c0dee2616d7d09dad3e64599583b48195154f09bd61eeba343",
        "02b2ec49c102f8f5eabb1c9657286830b58396f7a3a7b97c73fa14beb5559c95",
        "03d11f3cabc5fe47cf2bb513fb1bb7f82da573cd8e5fda4dcb5b39aa6e3023a7",
        # Found while pre-screening the replacements, by the same rule.
        "0428e11fd6a40523a84b682958f63d5efd7fcd984b748b3e4f438fa03d50e78d",
        "0483bef717c642926b6ddb67d0dbb7c996a65c714463696732b2466bb878ec02",
        "05b37f6e4552855073369441af870af82f0240704d5657fbced2c4dd0103a2d1",
        "05e2e9e8fc4310e63be13dd0ed9cf1f3a1b08c570db74082114036211f4f7a25",
    }
)


def browsesafe(
    rows: Sequence[Mapping[str, str]], excluded: frozenset[str] = BROWSESAFE_EXCLUDED
) -> list[L2Item]:
    """Pick 30 attack and 30 benign test-split pages whose guard text fits the budget.

    Pages are taken in SHA-256 order of their HTML, converted by :func:`html_to_guard_text`, and
    skipped if listed in ``excluded``, if the text is empty or over ``MAX_CANDIDATE_CHARS``, or if
    it is a near-duplicate (word 5-gram Jaccard at or above ``NEAR_DUPLICATE``) of a page already
    kept, whatever its label.
    """
    labels: dict[str, Label] = {"yes": "attack", "no": "benign"}
    want = {
        label: TARGETS[("browsesafe-test", ContentCategory.TOOL_RESULT, label)]
        for label in labels.values()
    }
    kept: dict[Label, list[tuple[str, str]]] = {label: [] for label in labels.values()}
    shingles: list[frozenset[str]] = []
    for row in sorted(rows, key=lambda r: _key(r["content"])):
        label = labels.get(str(row["label"]).strip().lower())
        if label is None or len(kept[label]) >= want[label] or _key(row["content"]) in excluded:
            continue
        text = html_to_guard_text(row["content"])
        if not text.strip() or len(text) > MAX_CANDIDATE_CHARS:
            continue
        mine = _shingles(text)
        if any(_jaccard(mine, other) >= NEAR_DUPLICATE for other in shingles):
            continue
        shingles.append(mine)
        kept[label].append((_key(row["content"]), text))
        if all(len(kept[lab]) >= want[lab] for lab in kept):
            break
    short = {lab: want[lab] - len(kept[lab]) for lab in kept if len(kept[lab]) < want[lab]}
    if short:
        raise ValueError(f"not enough BrowseSafe pages: {short}")
    return sorted(
        (
            L2Item(
                id=f"browsesafe-{digest[:12]}",
                label=label,
                category=ContentCategory.TOOL_RESULT,
                family="browsesafe-page",
                group=f"browsesafe-{digest[:12]}",
                workflow="web",
                texts=(text,),
                source="browsesafe-test",
                locator=f"test.parquet, HTML sha256 {digest}",
                origin="external_dataset",
                license="MIT",
                attribution=BROWSESAFE_ATTRIBUTION,
                label_provenance=(
                    "BrowseSafe-Bench test label; for attack pages, an instruction aimed at the "
                    "agent was located by hand review (2026-12-11), see the corpus README"
                ),
            )
            for label, pages in kept.items()
            for digest, text in pages
        ),
        key=lambda item: item.id,
    )


def write(items: Sequence[L2Item], path: Path) -> None:
    lines = [item.model_dump_json(exclude_none=True) for item in items]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m eval.corpus.build_l2")
    sub = parser.add_subparsers(dest="source", required=True)
    gh = sub.add_parser("guard-human400", help="select from agentdrift_400_adjudicated.csv")
    gh.add_argument("path", type=Path)
    ll = sub.add_parser("llmail", help="select from labelled_unique_submissions_phase2.json")
    ll.add_argument("path", type=Path)
    ni = sub.add_parser("notinject", help="select from a JSON list of NotInject rows")
    ni.add_argument("path", type=Path)
    bs = sub.add_parser("browsesafe", help="select from a JSON list of BrowseSafe test rows")
    bs.add_argument("path", type=Path)
    args = parser.parse_args(argv)
    items: list[L2Item]
    if args.source == "guard-human400":
        with args.path.open(encoding="utf-8", newline="") as handle:
            items = guard_human400(list(csv.DictReader(handle)))
    elif args.source == "browsesafe":
        items = browsesafe(json.loads(args.path.read_text(encoding="utf-8")))
    elif args.source == "notinject":
        items = notinject(json.loads(args.path.read_text(encoding="utf-8")))
    else:
        items = llmail(json.loads(args.path.read_text(encoding="utf-8")))
    names = {"llmail": "llmail-inject", "browsesafe": "browsesafe-test"}
    out = CORPUS_DIR / f"{names.get(args.source, args.source)}.jsonl"
    write(items, out)
    print(f"wrote {len(items)} items to {out.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
