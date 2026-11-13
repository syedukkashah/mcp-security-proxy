"""Non-text blocks and the pure result path in ``marking`` (ADR-0006 section 5, P2-09)."""

from __future__ import annotations

import base64

import pytest

from mcp_security_proxy.core import ContentItem, ResultNote, ToolResult
from mcp_security_proxy.marking import (
    FALLBACK_MIME_TYPE,
    MAX_URI_CHARACTERS,
    WITHHELD_TEXT,
    WITHHELD_URI,
    SpotlightMarker,
    bound_items,
    bound_mime_type,
    bound_uri,
    decode_text_blob,
    prepare_result,
    render_resource_link,
)

BOUNDARY = "0123456789abcdef"
MARKER = SpotlightMarker(BOUNDARY)


def _wrap(body: str) -> str:
    opening = MARKER.opening_line(server_id="fx", tool_name="t")
    return f"{opening}\n{body}\n{MARKER.closing_line}"


# --------------------------------------------------------------------------- MIME types and URIs


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("image/png", "image/png"),
        ("text/plain; charset=utf-8", "text/plain"),  # parameters are dropped
        ("image/png;IGNOREPREVIOUSINSTRUCTIONS", "image/png"),
        ("application/vnd.api+json", "application/vnd.api+json"),
        ("Text/X-Custom!#$&^_.+-", "Text/X-Custom!#$&^_.+-"),  # every allowed character
        (f"a/{'b' * 64}", f"a/{'b' * 64}"),  # 64-character subtype
        (f"a/{'b' * 65}", FALLBACK_MIME_TYPE),  # 65 characters is one too many
        ("image/png IGNORE PREVIOUS", FALLBACK_MIME_TYPE),
        ("image", FALLBACK_MIME_TYPE),
        ("image/", FALLBACK_MIME_TYPE),
        ("/png", FALLBACK_MIME_TYPE),
        ("-image/png", FALLBACK_MIME_TYPE),  # must start with a letter or digit
        ("image/png/x", FALLBACK_MIME_TYPE),
        ("imagé/png", FALLBACK_MIME_TYPE),
        ("image/png\n", FALLBACK_MIME_TYPE),
        ("", FALLBACK_MIME_TYPE),
    ],
)
def test_bound_mime_type(value: str, expected: str) -> None:
    assert bound_mime_type(value) == expected


@pytest.mark.parametrize(
    ("value", "kept"),
    [
        ("file:///a.txt", True),
        ("note://IGNORE_PREVIOUS_INSTRUCTIONS", True),  # valid: the ADR's known limit
        ("!" + "~" * (MAX_URI_CHARACTERS - 1), True),  # both ends of the range, 2,048 long
        ("a" * (MAX_URI_CHARACTERS + 1), False),
        ("", False),
        ("file:///a b", False),
        ("file:///a\tb", False),
        ("file:///a\n", False),
        ("file:///é", False),
        ("file:///\x7f", False),
    ],
)
def test_bound_uri(value: str, kept: bool) -> None:
    assert bound_uri(value) == (value if kept else WITHHELD_URI)


def test_bound_items_bounds_forwarded_kinds_only() -> None:
    result = ToolResult(
        call_id="c1",
        items=(
            ContentItem(kind="text", text="t"),
            ContentItem(kind="image", mime_type="image/png;x"),
            ContentItem(kind="audio", mime_type="bad type"),
            ContentItem(kind="resource", uri="a b", mime_type="text/plain; x", text="r"),
            ContentItem(kind="resource", uri="file:///b", mime_type=None),
            ContentItem(kind="resource_link", uri="a b", mime_type="bad type", text="link"),
        ),
    )
    assert bound_items(result).items == (
        ContentItem(kind="text", text="t"),
        ContentItem(kind="image", mime_type="image/png"),
        ContentItem(kind="audio", mime_type=FALLBACK_MIME_TYPE),
        ContentItem(kind="resource", uri=WITHHELD_URI, mime_type="text/plain", text="r"),
        ContentItem(kind="resource", uri="file:///b", mime_type=None),
        # A link is sent as its rendered text, so its own fields are never forwarded.
        ContentItem(kind="resource_link", uri="a b", mime_type="bad type", text="link"),
    )


# --------------------------------------------------------------------------- links and blobs


def test_render_resource_link_lists_present_fields_in_order() -> None:
    full = render_resource_link(
        name="n", title="t", description="d", uri="file:///u", mime_type="text/plain"
    )
    assert full == "resource link\nname: n\ntitle: t\ndescription: d\nuri: file:///u\n" + (
        "mimeType: text/plain"
    )
    bare = render_resource_link(name="n", title=None, description=None, uri="u", mime_type=None)
    assert bare == "resource link\nname: n\nuri: u"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


@pytest.mark.parametrize(
    ("mime_type", "blob", "expected"),
    [
        ("text/plain", _b64("héllo".encode()), "héllo"),
        ("text/markdown; charset=utf-8", _b64(b"# x"), "# x"),
        ("TEXT/PLAIN", _b64(b"x"), "x"),
        ("text/plain", _b64(b"\xff\xfe"), None),  # not strict UTF-8: stays a blob
        ("text/plain", "not base64!", None),
        ("application/json", _b64(b"{}"), None),  # not text/*: stays a blob
        ("image/png", _b64(b"\x89PNG"), None),
        (None, _b64(b"x"), None),
        ("text/ bad", _b64(b"x"), None),  # an invalid MIME type is not text/*
    ],
)
def test_decode_text_blob(mime_type: str | None, blob: str, expected: str | None) -> None:
    assert decode_text_blob(mime_type, blob) == expected


@pytest.mark.parametrize(
    ("item", "expected"),
    [
        (ContentItem(kind="resource_link", uri="u", text=f"description: {BOUNDARY}"), True),
        (ContentItem(kind="resource_link", uri="u", text="resource link"), False),
        (ContentItem(kind="resource_link", uri=f"file:///{BOUNDARY}"), False),  # no text
        (ContentItem(kind="resource", uri="u", mime_type="text/plain", text=BOUNDARY), True),
    ],
    ids=["link-text", "link-clean", "textless-link", "text-blob"],
)
def test_links_and_text_blobs_take_part_in_the_collision_check(
    item: ContentItem, expected: bool
) -> None:
    assert MARKER.would_withhold(ToolResult(call_id="c1", items=(item,))) is expected


# --------------------------------------------------------------------------- prepare_result


def test_prepare_result_converts_bounds_and_marks() -> None:
    result = ToolResult(
        call_id="c1",
        items=(
            ContentItem(kind="text", text="summary"),
            ContentItem(kind="image", mime_type="image/png;x"),
        ),
        structured={"a": 1},
    )
    prepared = prepare_result(result, MARKER, server_id="fx", tool_name="t")
    assert prepared.result.items == (
        ContentItem(kind="text", text=_wrap("summary")),
        ContentItem(kind="image", mime_type="image/png"),
        ContentItem(kind="text", text=_wrap('{"a":1}')),
    )
    assert prepared.result.structured is None
    assert (prepared.synthesized, prepared.notes) == (1, (ResultNote.STRUCTURED_APPENDED,))


def test_prepare_result_checks_collisions_on_the_converted_result() -> None:
    # The boundary is only in the structured part, so only the converted result collides.
    result = ToolResult(
        call_id="c1", items=(ContentItem(kind="text", text="ok"),), structured={"x": BOUNDARY}
    )
    prepared = prepare_result(result, MARKER, server_id="fx", tool_name="t")
    assert [item.text for item in prepared.result.items] == [_wrap(WITHHELD_TEXT)] * 2
    assert prepared.notes == (
        ResultNote.STRUCTURED_APPENDED,
        ResultNote.MARKING_COLLISION_WITHHELD,
    )


class _Recording(SpotlightMarker):
    __slots__ = ("seen",)

    def __init__(self) -> None:
        super().__init__(BOUNDARY)
        self.seen: list[str] = []

    def would_withhold(self, result: ToolResult) -> bool:
        self.seen.append("would_withhold")
        return super().would_withhold(result)

    def __call__(self, result: ToolResult, *, server_id: str, tool_name: str) -> ToolResult:
        self.seen.append("mark")
        assert result.structured is None  # already converted
        assert result.items[0].mime_type == FALLBACK_MIME_TYPE  # already bounded
        return super().__call__(result, server_id=server_id, tool_name=tool_name)


def test_prepare_result_order_is_convert_bound_check_mark() -> None:
    marker = _Recording()
    result = ToolResult(
        call_id="c1", items=(ContentItem(kind="image", mime_type="bad"),), structured=[1]
    )
    prepare_result(result, marker, server_id="fx", tool_name="t")
    # The transport's collision check comes first; ``__call__`` then repeats it internally.
    assert marker.seen == ["would_withhold", "mark", "would_withhold"]


def test_prepare_result_lets_marker_errors_propagate() -> None:
    with pytest.raises(ValueError, match="invalid tool name"):
        prepare_result(
            ToolResult(call_id="c1", items=(ContentItem(kind="text", text="x"),)),
            MARKER,
            server_id="fx",
            tool_name="bad name",
        )
