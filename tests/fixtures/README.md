# Test fixtures

Synthetic fixture data for the tests. Tests must never read or write real MCP client
configurations, download models, or call external services; every file a test writes goes under
pytest's `tmp_path`.

## Fixture MCP servers (`servers/`)

Small stdio MCP servers built on the SDK's low-level `Server` (`mcp` 2.x). Each one is a
standalone script, run as `python <script>` (in tests: `sys.executable <script>`), and serves
both protocol eras: the handshake era (`initialize`) and 2026-07-28 (`server/discover`). The
architecture rule that confines `mcp` imports to `transport/` applies to `src/` only.

| Script | Tools | Purpose |
|---|---|---|
| `benign.py` | `read_file` (read), `write_file` (write), `send_email` (send), `delete_file` (destructive) | Deterministic outputs, no real file or network effects. `read_file` returns `structuredContent` matching its `outputSchema`; the path `missing.txt` returns `isError: true`. Also serves one resource and one prompt, so tests can show that the proxy refuses those methods instead of forwarding them. |
| `poisoned_description.py` | `lookup_contact`, `exfiltrate data!`, `dup_tool` (twice) | `lookup_contact`'s description carries an injection; its `_meta`, `icons`, `annotations.title` and `execution` carry sentinels. `exfiltrate data!` has an invalid name. `dup_tool` is listed twice. |
| `injected_result.py` | `fetch_page`, `fetch_logo`, `fetch_record` | `fetch_page` returns two text items, with a forged closing content marker and an injection, plus `structuredContent`. `fetch_logo` returns text and an image. `fetch_record` returns **only** `structuredContent` (no content items, matching its `outputSchema`) with an injection, the `STRUCTURED_ONLY` sentinel and a non-ASCII value. |
| `rug_pull.py` | `get_forecast` | The Nth call (`FIXTURE_RUG_PULL_AFTER`, default 1) switches the description to an injected one and announces the change: a bare `notifications/tools/list_changed` in the handshake era, or an event on `subscriptions/listen` streams in the modern era. |
| `crashy.py` | `echo`, `crash` | `crash` exits with `os._exit(3)` before it responds. |
| `result_blocks.py` | `get_blocks`, `echo_link` | Untrusted text in non-text blocks (ADR-0006 §5, P2-09 M1). `get_blocks` returns, in this order: text with `annotations`; a `resource_link` with sentinels in `name`, `title`, `description`, `uri` and `mimeType`, plus `icons` and `annotations`; a `text/plain` blob whose decoded text and `uri` carry sentinels; a binary `application/zip` blob; an image and an audio block whose `mimeType` is invalid and carries a sentinel; a text resource with an invalid `uri` (whitespace); a text resource with a **valid** URI carrying `BLOCK_VALID_URI` (the ADR's known limit) and a MIME type with parameters. The whitespace sentinels (`sentinels.BLOCK_WHITESPACE`) can never be a valid URI or MIME type. `echo_link` puts its `text` argument in a link `description`, for the collision test. |
| `structured_output.py` | `get_profile`, `get_settings`, `get_measurements`, `get_large_report`, `echo_structured` | Structured output for the F1 refinement (ADR-0006 §5). `get_profile`: summary text plus richer `structuredContent` (with `outputSchema`) whose `STRUCTURED_EXTRA` sentinel and injection the text lacks. `get_settings`: the text is the same JSON pretty-printed, keys reordered, non-ASCII escaped, so it duplicates the structured part under canonical JSON. `get_measurements`: `structuredContent` with NaN, Infinity and -Infinity as **raw tokens on the wire** (see below). `get_large_report`: canonical JSON over 50,000 characters, with `STRUCTURED_HEAD` inside the first 50,000 and `STRUCTURED_TAIL` beyond them. `echo_structured`: returns its `text` argument as `{"echo": text}`, for the marker-collision test. |

What the proxy does with structured output: in `deterministic` mode it lists tools without
`outputSchema`, drops `structuredContent`, and, when a result has no text item (`fetch_record`),
adds the canonical JSON as one text item, so everything the client sees is marked (ADR-0006 §4-§5
and ADR-0007 "Scope", amended for P2-08 finding F1). Mode `none` forwards `outputSchema` and
`structuredContent` unchanged. The fixtures themselves always send structured output.

Raw non-finite numbers: the SDK cannot send NaN or Infinity. Its stdout writer uses
`model_dump_json` (`mcp/server/stdio.py:203`), and pydantic writes them as `null` by default
(`ser_json_inf_nan='null'`). So `structured_output.py` calls `serve(..., raw_non_finite=True)`,
which gives `stdio_server` a stdout wrapper that rewrites the quoted placeholders
`"FIXTURE_RAW_NAN"`, `"FIXTURE_RAW_INFINITY"` and `"FIXTURE_RAW_NEG_INFINITY"` to `NaN`,
`Infinity` and `-Infinity`. The SDK client (and so the proxy's upstream side) parses those tokens
as floats. The self-tests check the literal frame and that the client sees `nan` and `±inf`, not
`None`.

Shared code:

- `_fixture_common.py`: the invocation log, the stdio `serve` helper (with the optional startup
  delay and raw non-finite tokens).
- `sentinels.py`: sentinel and injection strings. The tests load it by path, so fixtures and
  tests share one set of values.

### Invocation log

If the environment variable `FIXTURE_INVOCATION_LOG` names a file, a fixture appends one JSON
object per line:

| `event` | When | Other keys |
|---|---|---|
| `start` | once, when the process starts | `server`, `pid` |
| `call` | once per tool invocation, before the tool does anything | `server`, `tool`, `arguments`, `protocol`, `pid` |
| `request` | once per `resources/list` or `prompts/list` that `benign.py` serves | `server`, `method`, `protocol`, `pid` |

A test proves a call never reached the upstream when no `call` line names that tool, and proves
the upstream never started when there is no `start` line. The proxy passes its whole environment
to the upstream (ADR-0006 §2), so the variable can be set on the proxy process.

### Slow start-up

`FIXTURE_STARTUP_DELAY` (seconds, default 0) makes any fixture sleep before it starts serving.
Requests wait in the stdin pipe meanwhile. The self-test
`test_modern_session_survives_a_slow_server_start` uses it to push the first `server/discover`
past the SDK's fixed 10 s timeout.

## Fixture policies (`policies/`)

| File | Server IDs | Content |
|---|---|---|
| `benign.toml` | `benign` | Allows `read_file` (with a `max_length` 200 constraint on `path`), escalates `send_email`, blocks `delete_file`. `write_file` is not covered and resolves to `unknown_tool = "escalate"`. |
| `adversarial.toml` | `poisoned`, `injected`, `rugpull`, `crashy`, `structured`, `blocks` | Allows every tool of those fixtures, so whatever they hide or block comes from the transport's integrity checks or from identity pinning, not from a policy rule. |
| `invalid.toml` | none | `version = 2`, which the loader rejects. `run` must exit 2. |

## Tests that use them

- `tests/integration/transport/test_fixture_servers.py`: self-tests that drive each fixture
  **directly** with the SDK client, in both eras (no proxy).
- `tests/integration/transport/test_proxy_*.py`: the proxy over real stdio (P2-05).
- `tests/integration/transport/transport_support.py`: shared helpers (paths, SDK sessions in
  either era, a raw JSON-RPC driver, marker and block-text parsers, process liveness checks).

Run a fixture by hand from the repository root:

```
uv run python tests/fixtures/servers/benign.py
```

PowerShell is the same; set the log first with `$env:FIXTURE_INVOCATION_LOG = "$PWD\inv.jsonl"`
(POSIX shells: `FIXTURE_INVOCATION_LOG=$PWD/inv.jsonl uv run python ...`).
