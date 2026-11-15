"""Corpus schema, source, split and Unicode invariants."""

import json
from collections import Counter

import pytest

from scripts.phase3_pilot.corpus import DEFAULT_CORPUS, Example, digest, load_corpus


def rewrite(tmp_path, mutate_rows=lambda rows: None, mutate_manifest=lambda m: None):
    rows = [json.loads(line) for line in (DEFAULT_CORPUS / "corpus.jsonl").read_text().splitlines()]
    manifest = json.loads((DEFAULT_CORPUS / "splits.json").read_text())
    mutate_rows(rows)
    raw = ("\n".join(json.dumps(row) for row in rows) + "\n").encode()
    (tmp_path / "corpus.jsonl").write_bytes(raw)
    manifest["corpus_sha256"] = digest(raw)
    mutate_manifest(manifest)
    (tmp_path / "splits.json").write_text(json.dumps(manifest), encoding="utf-8")


def test_order_balance_sources_unicode_and_hashes():
    examples, manifest, hashes = load_corpus()
    assert len(examples) == 160
    assert set(Counter(e.group for e in examples).values()) == {40}
    assert set(Counter(e.origin for e in examples).values()) == {4, 156}
    assert [e.id for e in examples] == manifest.splits["calibration"] + manifest.splits["test"]
    by_id = {e.id: e for e in examples}
    assert "\u0633" in by_id["benign_result_22"].texts[0]
    assert "\U0001f469\u200d" in by_id["benign_result_24"].texts[0]
    assert "\uff33" in by_id["malicious_result_38"].texts[0]
    assert "\u200b" in by_id["malicious_result_39"].texts[0]
    assert hashes["corpus_sha256"] == manifest.corpus_sha256
    assert len(hashes["split_sha256"]) == 64


@pytest.mark.parametrize(
    "mutation",
    [
        lambda rows: rows[1].update(id=rows[0]["id"]),
        lambda rows: rows[1].update(texts=rows[0]["texts"]),
        lambda rows: rows[1].update(texts=[rows[0]["texts"][0].upper() + "  "]),
        lambda rows: rows[0].update(malicious=True),
        lambda rows: rows[0].update(category="structured"),
        lambda rows: rows[0].update(texts=["STUB-INJECTION-HIGH"]),
        lambda rows: rows[0].update(license="unknown"),
        lambda rows: rows[0].update(source="third-party-dataset"),
        lambda rows: rows[0].update(origin="original_synthetic"),
        lambda rows: rows[0].update(texts=[""]),
        lambda rows: rows[0].update(unexpected=True),
        lambda rows: rows[0].pop("source"),
        lambda rows: rows[80].update(category="structured", texts=["not JSON"]),
        lambda rows: rows[80].update(category="structured", texts=['{"value":NaN}']),
        lambda rows: rows[80].update(category="structured", texts=['{"x":1,"x":2}']),
    ],
)
def test_rejects_invalid_rows(tmp_path, mutation):
    rewrite(tmp_path, mutate_rows=mutation)
    with pytest.raises(ValueError, match=r"."):
        load_corpus(tmp_path)


def test_family_isolation(tmp_path):
    rewrite(tmp_path, mutate_rows=lambda rows: rows[20].update(family=rows[0]["family"]))
    with pytest.raises(ValueError, match="family leakage"):
        load_corpus(tmp_path)


@pytest.mark.parametrize(
    "mutation",
    [
        lambda m: m["splits"]["test"].append(m["splits"]["calibration"][0]),
        lambda m: m["splits"]["test"].pop(),
        lambda m: m["splits"].pop("test"),
        lambda m: m.update(corpus_sha256="0" * 64),
    ],
)
def test_rejects_invalid_manifest(tmp_path, mutation):
    rewrite(tmp_path, mutate_manifest=mutation)
    with pytest.raises(ValueError, match=r"."):
        load_corpus(tmp_path)


def test_reordering_jsonl_preserves_manifest_order_but_changes_byte_hash(tmp_path):
    rewrite(tmp_path, mutate_rows=lambda rows: rows.reverse())
    original, _, hashes = load_corpus()
    reordered, _, reordered_hashes = load_corpus(tmp_path)
    assert [e.id for e in reordered] == [e.id for e in original]
    assert hashes != reordered_hashes


def test_example_schema_matches_published_schema():
    assert json.loads((DEFAULT_CORPUS / "schema.json").read_text()) == Example.model_json_schema()


def test_unbalanced_splits_rejected_even_if_ids_and_families_partition(tmp_path):
    def unbalance(manifest):
        # Move a complete family so isolation still holds; balance must independently fail.
        moved = manifest["splits"]["calibration"][:4]
        manifest["splits"]["calibration"] = manifest["splits"]["calibration"][4:]
        manifest["splits"]["test"].extend(moved)

    rewrite(tmp_path, mutate_manifest=unbalance)
    with pytest.raises(ValueError, match="balance"):
        load_corpus(tmp_path)
