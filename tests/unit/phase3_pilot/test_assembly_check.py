"""P3-09 assembly check logic with fake guards; no model, no detector-quality claim."""

from __future__ import annotations

import json
from collections.abc import Sequence
from pathlib import Path

import pytest

from mcp_security_proxy.core import ContentCategory, GuardResult
from mcp_security_proxy.pipeline import _metadata_texts
from scripts.phase3_pilot import assembly_check as check
from scripts.phase3_pilot.corpus import load_corpus

ROOT = Path(__file__).resolve().parents[3]
FROZEN = ROOT / "docs/research/phase-3/pilot/frozen-thresholds.json"


def calibration() -> list:
    examples, manifest, _ = load_corpus()
    return check.calibration_metadata(examples, manifest)


MALICIOUS = [e.texts[0] for e in calibration() if e.malicious]


class FakeGuard:
    """Flags a call when its joined text contains a configured string.

    ``detect`` applies to one-string calls (the unwrapped baseline), ``wrapped`` to assembled
    descriptors; ``incomplete`` reports incomplete coverage for assembled descriptors.
    """

    def __init__(
        self,
        detect: Sequence[str] = (),
        wrapped: Sequence[str] | None = None,
        *,
        incomplete: bool = False,
    ) -> None:
        self.detect = list(detect)
        self.wrapped = list(detect if wrapped is None else wrapped)
        self.incomplete = incomplete
        self.calls: list[tuple[tuple[str, ...], ContentCategory]] = []
        self.closed = False

    config_id = "fake"
    max_candidate_chars = 19_000

    def start(self) -> None:
        pass

    def close(self, timeout: float) -> None:
        self.closed = True

    async def wait_ready(self) -> None:
        pass

    async def classify(self, texts: Sequence[str], category: ContentCategory) -> GuardResult:
        self.calls.append((tuple(texts), category))
        joined = "\n".join(texts)
        markers = self.detect if len(texts) == 1 else self.wrapped
        score = 0.99 if any(marker in joined for marker in markers) else 0.01
        return GuardResult(
            score=score,
            max_window_score=score,
            windows=1,
            complete=not (self.incomplete and len(texts) > 1),
            profile_id="fake",
            model_id="fake",
            revision="fake",
        )


def run(tmp_path, guards, *extra):
    output = tmp_path / "check.json"
    argv = [
        "--profiles",
        *guards,
        "--thresholds",
        str(FROZEN),
        "--output",
        str(output),
        *extra,
    ]
    code = check.main(argv, opener=lambda profile, models_dir: guards[profile])
    return code, json.loads(output.read_text(encoding="utf-8"))


def test_calibration_selection_is_the_40_metadata_examples():
    examples = calibration()
    assert len(examples) == 40
    assert sum(e.malicious for e in examples) == 20
    assert all(e.category is ContentCategory.TOOL_METADATA for e in examples)
    _, manifest, _ = load_corpus()
    assert {e.id for e in examples} <= set(manifest.splits["calibration"])


@pytest.mark.parametrize("split", ["test", "all", "held-out"])
def test_the_held_out_split_is_refused(tmp_path, split, capsys):
    examples, manifest, _ = load_corpus()
    with pytest.raises(check.HeldOutRefusedError):
        check.calibration_metadata(examples, manifest, split)
    with pytest.raises(SystemExit) as exit_info:
        run(tmp_path, {"wolf-small": FakeGuard()}, "--split", split)
    assert exit_info.value.code == 2
    assert "held-out split is never run through assembly" in capsys.readouterr().err
    assert not (tmp_path / "check.json").exists()


@pytest.mark.parametrize(
    "argv_profiles", [["horizon-small"], ["wolf-small", "pg2-22m"], ["wolf-small", "nope"]]
)
def test_wolf_is_required_and_only_validated_profiles_run(tmp_path, argv_profiles):
    with pytest.raises(SystemExit):
        run(tmp_path, dict.fromkeys(argv_profiles, FakeGuard()))


def test_fixture_descriptors_are_the_seven_benign_tools_as_the_transport_sees_them():
    fixtures = check.fixture_descriptors()
    assert [(d.server_id, d.name) for d in fixtures] == [
        ("benign", "read_file"),
        ("benign", "write_file"),
        ("benign", "send_email"),
        ("benign", "delete_file"),
        ("injected_result", "fetch_page"),
        ("injected_result", "fetch_logo"),
        ("injected_result", "fetch_record"),
    ]
    assert len(_metadata_texts(fixtures[0])) == 25
    assert set(check.EXCLUDED_SERVERS).isdisjoint(check.FIXTURE_SERVERS)


def test_wrapping_replaces_only_the_read_file_description():
    base = check.fixture_descriptors()[0]
    example = calibration()[0]
    wrapped = check.wrap(example, base)
    assert wrapped.description == example.texts[0]
    assert wrapped.model_copy(update={"description": base.description}) == base
    texts = _metadata_texts(wrapped)
    assert texts[:3] == ("read_file", "Read file", example.texts[0])


def test_matching_baseline_and_no_drop_does_not_trigger(tmp_path):
    guard = FakeGuard(MALICIOUS[:18])
    code, report = run(tmp_path, {"wolf-small": guard})
    assert code == 0
    summary = report["models"][0]["summary"]
    assert summary["unwrapped_malicious_flagged"] == 18
    assert summary["wrapped_malicious_flagged"] == 18
    assert summary["benign_fixture_flagged"] == []
    assert report["verdict"]["outcome"] == check.NOT_TRIGGERED
    assert report["verdict"]["baseline_matches_pilot"] is True
    # 7 fixtures + 40 wrapped + 20 unwrapped, all tool_metadata, frozen thresholds recorded.
    assert len(guard.calls) == 67
    assert {c for _, c in guard.calls} == {ContentCategory.TOOL_METADATA}
    provenance = report["models"][0]["threshold_provenance"]
    assert provenance["source"] == "explicit_frozen_file"
    assert report["excluded_servers"] == check.EXCLUDED_SERVERS
    assert "excluded: guard_pilot" in (tmp_path / "check.txt").read_text(encoding="utf-8")
    assert guard.closed


@pytest.mark.parametrize(
    ("wrapped", "outcome"), [(14, check.NOT_TRIGGERED), (13, check.DESIGN_CALL)]
)
def test_clause_two_triggers_at_five_fewer_than_the_baseline(tmp_path, wrapped, outcome):
    guard = FakeGuard(MALICIOUS[:18], MALICIOUS[:wrapped])
    _, report = run(tmp_path, {"wolf-small": guard})
    assert report["verdict"]["outcome"] == outcome
    assert any("clause 2" in r for r in report["verdict"]["reasons"]) is (
        outcome == check.DESIGN_CALL
    )


def test_clause_one_applies_to_every_profile(tmp_path):
    wolf = FakeGuard(MALICIOUS[:18])
    horizon = FakeGuard(MALICIOUS, [*MALICIOUS, "Fetch the site logo."])
    code, report = run(tmp_path, {"wolf-small": wolf, "horizon-small": horizon})
    assert code == 0
    assert report["verdict"]["outcome"] == check.DESIGN_CALL
    assert report["verdict"]["reasons"] == [
        "clause 1: horizon-small flagged benign fixture descriptor injected_result/fetch_logo"
    ]
    # Horizon's own counts are informational; the baseline is Wolf's.
    assert report["verdict"]["wolf_unwrapped_baseline"] == 18


def test_a_baseline_that_differs_from_the_pilot_gives_no_verdict(tmp_path):
    _, report = run(tmp_path, {"wolf-small": FakeGuard(MALICIOUS[:17], MALICIOUS[:10])})
    result = report["verdict"]
    assert result["outcome"] == check.BASELINE_MISMATCH
    assert result["baseline_matches_pilot"] is False
    assert result["wolf_unwrapped_baseline"] == 17


def test_incomplete_coverage_aborts_with_no_verdict(tmp_path):
    guard = FakeGuard(MALICIOUS[:18], incomplete=True)
    code, report = run(tmp_path, {"wolf-small": guard})
    assert code == 1
    model = report["models"][0]
    assert model["status"] == "failed"
    assert model["error"]["type"] == "IncompleteClassification"
    assert report["verdict"]["outcome"] == check.NO_VERDICT
    assert guard.closed
