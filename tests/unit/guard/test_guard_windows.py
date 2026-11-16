"""Token windows: coverage, overlap, the special-token edge and the window cap."""

from __future__ import annotations

import itertools

import pytest
from hypothesis import given
from hypothesis import strategies as st

from mcp_security_proxy.guard.catalog import PROFILES
from mcp_security_proxy.guard.profiles import WindowSpec
from mcp_security_proxy.guard.windows import (
    DOCUMENT_SEPARATOR,
    INPUT_ASSEMBLY_VERSION,
    Window,
    join_texts,
    plan_windows,
    spans,
    wrap,
)

SPEC = WindowSpec(size=10, overlap=2, special_tokens=2, max_windows=100)  # 8 content tokens


def test_spans_step_back_by_the_overlap() -> None:
    assert spans(20, SPEC) == [(0, 8), (6, 14), (12, 20)]


def test_empty_text_gets_one_empty_window() -> None:
    assert spans(0, SPEC) == [(0, 0)]


def test_negative_count_and_empty_input_raise() -> None:
    with pytest.raises(ValueError, match="negative"):
        spans(-1, SPEC)
    with pytest.raises(ValueError, match="nothing to classify"):
        plan_windows([], SPEC)


def test_special_token_edge_is_never_truncated() -> None:
    # Exactly size - special_tokens content tokens fit one window; one more needs a second.
    assert spans(8, SPEC) == [(0, 8)]
    assert spans(9, SPEC) == [(0, 8), (6, 9)]
    full = wrap(list(range(8)), [101], [102], SPEC.size)
    assert len(full) == SPEC.size
    assert full[0] == 101
    assert full[-1] == 102
    with pytest.raises(ValueError, match="positions"):
        wrap(list(range(9)), [101], [102], SPEC.size)


@pytest.mark.parametrize(
    ("profile_id", "expected"),
    [
        ("pg2-22m", [(0, 510), (510, 1020), (1020, 1021)]),
        ("horizon-small", [(0, 1021)]),
        ("wolf-small", [(0, 1021)]),
    ],
)
def test_profile_windows_short_text(profile_id: str, expected: list[tuple[int, int]]) -> None:
    assert spans(1021, PROFILES[profile_id].window) == expected


@pytest.mark.parametrize(
    ("profile_id", "second_start"),
    [("pg2-22m", 510), ("horizon-small", 2046 - 512), ("wolf-small", 2046 - 64)],
)
def test_profile_windows_at_the_boundary(profile_id: str, second_start: int) -> None:
    window = PROFILES[profile_id].window
    content = window.size - 2
    assert spans(content, window) == [(0, content)]
    assert spans(content + 1, window)[1][0] == second_start
    # Wolf's inference.py: windows of 2,046 tokens plus CLS and SEP; next start = end - 64.


def test_payload_across_a_boundary_is_seen_whole_when_it_fits_the_overlap() -> None:
    # A payload of up to overlap + 1 tokens is fully inside some window, wherever it starts.
    length = SPEC.overlap + 1
    for start in range(40 - length + 1):
        assert any(a <= start and start + length <= b for a, b in spans(40, SPEC)), start


def test_non_overlapping_profile_can_split_a_payload() -> None:
    # PG2's documented method (non-overlapping chunks): a payload straddling the boundary is
    # scored in two pieces. This is the reference behaviour, recorded here as a known limit.
    window = PROFILES["pg2-22m"].window
    chunks = spans(1020, window)
    payload = (505, 515)
    assert not any(a <= payload[0] and payload[1] <= b for a, b in chunks)


def test_plan_covers_several_texts_in_order() -> None:
    plan = plan_windows([3, 9], SPEC)
    assert plan.windows == (Window(0, 0, 3), Window(1, 0, 8), Window(1, 6, 9))
    assert plan.complete


def test_cap_marks_the_plan_incomplete() -> None:
    capped = WindowSpec(size=10, overlap=2, special_tokens=2, max_windows=2)
    exact = plan_windows([14], capped)
    assert exact.complete
    assert len(exact.windows) == 2
    over = plan_windows([20], capped)
    assert not over.complete
    assert over.windows == (Window(0, 0, 8), Window(0, 6, 14))
    assert over.planned == 3
    # A later text beyond the cap gets no windows at all.
    later = plan_windows([14, 1], capped)
    assert not later.complete
    assert all(window.text_index == 0 for window in later.windows)


@given(
    n=st.integers(min_value=0, max_value=500),
    content=st.integers(min_value=1, max_value=40),
    overlap_fraction=st.floats(min_value=0, max_value=0.95),
)
def test_spans_cover_every_token_within_the_window_size(
    n: int, content: int, overlap_fraction: float
) -> None:
    overlap = min(content - 1, int(content * overlap_fraction))
    spec = WindowSpec(size=content + 2, overlap=overlap, special_tokens=2, max_windows=1)
    result = spans(n, spec)
    covered: set[int] = set()
    for start, end in result:
        assert 0 <= start <= end <= n
        assert end - start <= content
        covered.update(range(start, end))
    assert covered == set(range(n))
    assert result[-1][1] == n
    for (_, end), (next_start, _) in itertools.pairwise(result):
        assert end - next_start == overlap


def test_join_keeps_every_string_in_order_with_one_newline() -> None:
    assert DOCUMENT_SEPARATOR == "\n"
    assert join_texts(["read_file", "Read file", "", "type"]) == "read_file\nRead file\n\ntype"
    with pytest.raises(ValueError, match="nothing to classify"):
        join_texts([])


@given(st.text())
def test_join_of_one_string_is_that_string(text: str) -> None:
    assert join_texts([text]) == text


def test_assembly_version_names_the_newline_join() -> None:
    # 1 was "every string is its own document" (before P3-09); stored records keyed by a
    # config_id from that assembly must never match again.
    assert INPUT_ASSEMBLY_VERSION == 2


@pytest.mark.parametrize("profile_id", sorted(PROFILES))
def test_many_short_strings_fit_one_window_once_joined(profile_id: str) -> None:
    # The read_file regression: 25 short strings needed 25 windows against a cap of 4 or 8.
    window = PROFILES[profile_id].window
    texts = ["word"] * 25
    assert not plan_windows([1] * 25, window).complete  # the old per-string plan
    joined = join_texts(texts)
    plan = plan_windows([len(joined.split())], window)  # one token per word
    assert plan.complete
    assert len(plan.windows) == 1
