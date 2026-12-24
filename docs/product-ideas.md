# Product ideas and future direction

> **This is an ideas backlog, not a specification.**
> [`project-brief.md`](project-brief.md) remains the canonical statement of requirements, and the
> phase plans in [`plans/`](plans/) say what is actually being built. Nothing here is approved
> or binding until it is moved into the brief or a phase plan through the normal review and
> approval process. Agents may read this file for context and may suggest that an idea fits a
> phase, but must not implement anything from it without that approval.
>
> Owner: project owner. Anyone may propose additions; the owner decides status.
> Started: 2026-11-15.

## Parked on 2026-12-24

Not active work. The active list is "What's left" in the [README](../README.md#whats-left).

| Item | Where it stands |
|---|---|
| Stronger uncensored attackers against weaker models | Future direction. One uncensored model was qualified; none has run in the study |
| Extra attacker studies (ADG, ADG-T3) | Built, not run. RP is parked too unless the evaluation sign-off needs it |
| Guard fine-tuning (PRs #150-#153) | Open PRs, untouched. The brief excludes training |
| Upstream servers over HTTP | [ADR-0017](decisions/0017-streamable-http-upstreams.md), proposed |
| Native or desktop approval pop-up (section 4.2) | Needs a new ADR and full disclosure ([ADR-0015](decisions/0015-form-display-compatibility.md)). A localhost approval page is banned ([ADR-0012](decisions/0012-terminal-approval.md)) |
| Turn receipts and copied-text marks | [ADR-0025](decisions/0025-receipts-answer-provenance-approval-prompts.md), accepted, not built |
| Block explanations with evidence | [ADR-0027](decisions/0027-block-explanations-with-evidence.md), proposed, on an unmerged branch |
| Audit (dry-run) mode | Phase 8+ ([product vision](product-vision.md)) |

Statuses in the tables below are from November 2026. Already shipped since then: the model
registry, `guard download`, `guard doctor`, the terminal approval channel, the client config
adapters and a size limit on tool results.

## How to use this file

- Add ideas freely, under the closest section, as a row or a short subsection.
- Give each idea a **status** and, once known, a **target phase**:

  | Status | Meaning |
  |---|---|
  | `idea` | Captured, not evaluated |
  | `proposed` | Evaluated; worth doing; waiting for a phase |
  | `planned` | Written into a phase plan (name the phase) |
  | `done` | Implemented and merged (link the PR or ADR) |
  | `dropped` | Decided against (keep the row and say why) |

- At the start of each phase's planning, review this file: move ripe ideas into the phase plan,
  update statuses, and record decisions in the change log at the end.
- Keep the project's principles in mind for every idea: **local-first, no third-party security
  inference, fail closed, never claim protection that is not there.**

---

## 0. Direction

The project is a university course project **and** is intended to become a real, open-source
product. Course requirements stay a subset of the goals; product features may go beyond them.

| Item | Status | Notes |
|---|---|---|
| Update the brief to reflect the product goal | `proposed` | Move "graphical interface", "Streamable HTTP", "PyPI release" from section 5 exclusions to later phases; keep local-first, no external security APIs and fail-closed unchanged. Owner-approved PR, per brief section 9. |
| Choose the long-term license | `proposed` | Currently MIT. Options: MIT (maximum adoption), **Apache-2.0** (permissive plus explicit patent grant; leaning this way for a security product), AGPL-3.0 (blocks closed forks and hosted services, but many companies ban it). Relicensing is easy now (no outside contributors yet). Never copy code from AGPL projects into this repo. Not legal advice. |

---

## 1. Installation and distribution

| Idea | Status | Target | Notes |
|---|---|---|---|
| `uv tool install mcp-security-proxy` / `pipx install` as the documented install | `proposed` | Phase 7 | Base install = `deterministic` mode, no PyTorch, no model. |
| Optional extras: `[guard]`, later `[guard-vision]`, `[guard-audio]` | `proposed` | Phase 3+ | Keeps the base install small. |
| One-line installer (`install.sh`, `install.ps1`) | `idea` | Phase 7 | Installs `uv` if missing, picks the right PyTorch build (CPU-only by default), runs `guard doctor`, offers (never forces) a model download. Script versioned in the repo, short and readable, published checksums. Always document the plain `uv tool install` path first-class, since piping scripts to a shell is distrusted by security users. |
| CPU-only PyTorch guidance (especially Windows) | `proposed` | Phase 3 | Avoids multi-GB GPU builds most users do not need. |
| PyPI Trusted Publishing from GitHub Actions, with build attestations | `proposed` | Phase 7 | No long-lived upload tokens; users can verify a package came from this repo's CI. |
| Signed releases, checksums, optional SBOM | `idea` | Phase 7 | Supply-chain hygiene expected of a security tool. |

---

## 2. Model cookbook (guard models)

Inspired by the "Cookbook" in Odysseus (hardware-aware model recommendations). Our models are
small, so the question is less "does it fit?" and more "which artifact is safe and how fast is it
on this machine?". **Licensing caution:** Odysseus is reported as AGPL-3.0 and adapted its hardware
detection from llmfit; borrow ideas, not code, unless a license check clears it.

### 2.1 Commands

| Idea | Status | Target | Notes |
|---|---|---|---|
| **Model registry file** in the repo | `proposed` | Phase 3 | One entry per profile: model ID, pinned revision, file hashes, license, gated or not, supported runtimes, CPU requirements (e.g. VNNI), label mapping, window, overlap, aggregation, default thresholds. Single source for the cookbook, `guard download`, the adapter and the validated-artifacts allowlist. |
| `guard download <profile>` | `planned` | Phase 3 | Shows source, license, size and destination; asks for consent; downloads the pinned revision; verifies hashes; stores under the user data directory. Only accepts registry entries. |
| `guard doctor` | `proposed` | Phase 3 (minimal), later fuller | Detects CPU instruction sets (AVX2, AVX-512, VNNI; x86 vs ARM), GPU (CUDA, Metal), RAM, free disk; filters the registry; **runs a short local benchmark** and reports measured latency; recommends a profile and prints the exact download command. Blocks incompatible artifacts (e.g. Wolf INT8 on non-VNNI x86). |
| `guard import <path>` | `idea` | Phase 3 or 7 | For offline / air-gapped machines: verify a copied model folder against registry hashes. |
| `guard list`, `guard remove` | `idea` | Phase 3 or 7 | See and delete downloaded weights (roughly 100 MB to 1 GB each). |
| Machine-readable output (`--json`) for `guard doctor`, `guard list` | `proposed` | Phase 3+ | Needed by the future UI. |

### 2.2 Loading and privacy rules

| Idea | Status | Notes |
|---|---|---|
| Offline by default | `proposed` | Load from a local path; set `HF_HUB_OFFLINE=1` and `HF_HUB_DISABLE_TELEMETRY=1` inside the proxy; network only in `guard download`. |
| Test that inference makes no network calls | `proposed` | E.g. block sockets during the opt-in model test. |
| Safe loading | `proposed` | `safetensors` only, `trust_remote_code=False`, pinned revision plus hash. |
| Never store or request Hugging Face tokens | `proposed` | Gated models: user logs in with Hugging Face's own tooling; the proxy never touches the token. Do not redistribute gated weights. |

### 2.3 Candidate models (detection)

| Model | Role | Notes |
|---|---|---|
| Prompt Guard 2 22M | Reference baseline | Gated (Llama 4 license, personal details to Meta). 512-token windows. Targets explicit override attempts. |
| Horizon Prompt Injection Guard Small | First challenger | Apache-2.0, ungated, trained on injections in documents and tool outputs, ONNX available. Card: misses bare out-of-place tasks (BIPIA recall 36%), flags some benign role-play. |
| Wolf Defender Small | Second challenger | Apache-2.0, ungated, 2K windows, Smooth-Max aggregation, ONNX variants; INT8 near-random on non-VNNI x86, use x86-safe variants. |
| Prompt Guard 2 86M | Multilingual comparison | Same gate; larger. |
| Wolf Defender Edge | Constrained hardware | ~80M; validate the exact artifact. |
| ProtectAI v2 | Historical baseline | Model card announces project archival. |
| Others to watch | `idea` | Sheltron Prompt Guard 68M, Galvanize 3, Sentinel v2 (gated, Elastic license), PIGuard (custom loader code). Self-reported numbers only; evaluate before adding. |

Selection is decided by measurement (Phase 3 pilot, Phase 6 evaluation), never by published tables.

---

## 3. Non-text content (images, audio, binaries)

Principle: every block type is **inspected, bounded, or explicitly governed by policy**, and
anything not inspected is recorded as `not inspected`, never as benign.

### 3.1 Layer 1: deterministic controls (no models)

| Idea | Status | Target | Notes |
|---|---|---|---|
| Per-server media policy | `proposed` | Phase 3 | `media = "forward" \| "taint" \| "withhold"`, `allowed_media`, `max_media_bytes`. Default `taint` for untrusted servers, `forward` for trusted. |
| Provenance label next to media blocks | `proposed` | Phase 3 | A marked text item before each image/audio block: untrusted, from server X, tool Y; treat any text in it as data. |
| Magic-byte sniffing | `proposed` | Phase 3 | Withhold blocks whose content does not match the declared MIME type. |
| Size and dimension caps before decoding | `proposed` | Phase 3 | Blocks decompression bombs. |
| Optional image re-encoding | `idea` | later | Strips EXIF and PNG text chunks; neutralizes many malformed-file tricks. |
| Extend the S3 client matrix: which block types each client shows its model | `proposed` | Phase 3 spike | Decides which media work actually matters. |

### 3.2 Layer 2: extractors (media to text, then the existing guard)

| Idea | Status | Notes |
|---|---|---|
| `Extractor` interface in `core` (bytes + MIME to text + "fully read?" flag) | `proposed` | Implementations in optional extras. |
| Document text extraction (PDF, Word) | `idea` | First priority: cheap, high value, catches hidden text. |
| Image extraction profiles | `idea` | `vision-fast`: PP-OCR (tiny/small), any CPU, scene text and overlays. `vision-doc`: GLM-OCR (MIT) or PaddleOCR-VL, document images. `vision-vlm`: a small Qwen3-VL, GPU recommended, stylized or obscured text. `guard doctor` recommends one by hardware. Check every license before adding to the registry. |
| Audio transcription (`faster-whisper` / `whisper.cpp`, small models) | `idea` | Lowest priority; few coding agents pass audio to the model. |
| Archives and executables | `idea` | Never unpacked by default; governed by the media policy only. |
| Extractor sandboxing | `proposed` | Separate process with time and memory limits; crash or timeout means not inspected; fail closed. |

**VLM safety rules** (a generative model can itself be prompt-injected):
- the VLM only **transcribes**; the text classifier and policy decide;
- its output is treated as untrusted text (marked and guarded);
- run OCR as well and guard both outputs;
- an empty VLM transcription where OCR found text is itself a warning sign.

**Known limits:** adversarial pixel perturbations and meaning conveyed without words are not
caught by any reader; only policy and taint apply there.

---

## 4. User interface

The CLI stays the engine; every UI calls it. One implementation of the security logic.

### 4.1 Setup and management app

| Idea | Status | Notes |
|---|---|---|
| Discover / protect / restore with diffs and backups shown before writing | `idea` | Front end for Phase 5 commands. |
| Policy editor with live `policy validate` | `idea` | Plus a library of example policies for common MCP servers (needed anyway, since deny-by-default blocks everything). |
| Model management (cookbook UI) | `idea` | Front end for `guard doctor`, `download`, `list`, `remove`. |
| Event viewer | `idea` | Reads the redacted JSONL log: what was blocked or quarantined and why. |
| Technology | `idea` | Tauri or Electron, or `mcp-security-proxy ui` on localhost. A localhost UI must bind to localhost only, use a random per-launch token and CSRF protection, or it becomes an attack surface. |

### 4.2 Approval pop-ups (tray app)

| Idea | Status | Notes |
|---|---|---|
| Tray app with out-of-band OS approval dialogs | `idea` | Strongest UI feature: the dialog lives outside the agent's context, so tool output cannot answer or fake it; works across clients; one app serves many proxy processes. |
| Approval channel as a documented local protocol | `proposed` | **Phase 4 enabler:** named pipe or socket with a per-session token, "request in, decision out". Terminal or elicitation is the first front end; the tray app plugs in later without proxy changes. |
| Dialog rules | `idea` | Countdown below client tool timeouts (Codex ~60 s); deny on timeout; no default-focused Allow; deliberate confirmation for high-impact actions; arguments shown as escaped, size-limited plain text; headless/SSH/container sessions deny. |
| Taint visibility | `idea` | Show when a session is tainted and why. |

### 4.3 Client coverage

| Client | Status for this proxy |
|---|---|
| Claude Code | Works (tested end to end in Phase 2) |
| Claude Desktop | Works for local stdio servers in its config; needs a Phase 5 config adapter |
| Codex CLI and ChatGPT desktop app | Work; they share `~/.codex/config.toml` (one adapter covers both) |
| Gemini CLI | Works over stdio; no elicitation, so in-client approval always denies |
| ChatGPT web | Out of reach: its connectors run on OpenAI's side, not the laptop |
| Remote MCP servers over HTTP | Needs the Streamable HTTP transport (see section 6) |

---

## 5. Coverage beyond MCP traffic

The proxy only sees MCP traffic routed through it. Ideas to narrow that gap:

| Idea | Status | Notes |
|---|---|---|
| Claude Code `PreToolUse` hook reusing the policy engine | `idea` | `mcp-security-proxy hook pre-tool` turns native Bash/Edit calls into `ToolCall`s and runs the same pipeline. Must set `onFailure: block` and always exit 2 on failure (hooks fail open by default). Best-effort, not a sandbox; Claude Code only unless other clients have equivalents. |
| "MCP-only mode" documentation | `idea` | Disable native shell/edit tools and route everything through proxied MCP servers. Trade-offs: visibility but weak control over free-form shell commands, reduced agent capability, per-client config the user can undo. |
| OS-level sandboxing guidance | `idea` | Containers, VMs, restricted users, network egress allowlists: the only real containment for native actions. Document as defense in depth. |

---

## 6. Transports and protocol coverage

| Idea | Status | Notes |
|---|---|---|
| Streamable HTTP transport | `idea` | Covers remote MCP servers; `transport/` package boundary is the extension point (A6). |
| Resources and prompts proxying (inspected) | `idea` | Currently refused by the allowlist. |
| Config adapters for Claude Desktop and Codex/ChatGPT desktop | `proposed` | Phase 5. |
| Narrow the upstream environment | `idea` | Today the upstream inherits the full environment. |

---

## 7. Hardening backlog

From reviews and discussions; several deferred to Phase 7.

| Item | Status | Source |
|---|---|---|
| Per-result marking boundary instead of per-session | `planned` (Phase 7) | P2-09 O1 |
| Keyed digests (unsalted SHA-256 of short outputs can be guessed) | `planned` (Phase 7) | P2-09 O2 |
| Map upstream JSON-RPC errors (e.g. invalid params) instead of a generic error | `planned` (Phase 7) | P2-09 O3 |
| Size bounds on single huge messages; pin-check timing | `planned` (Phase 7) | P2-09 O4 |
| Log the final character count sent to the client | `proposed` | Structured-output degradation metrics |
| Record which tools return structured content, and its size | `proposed` | Per-tool evaluation reporting |
| Duplicate check: optional matching of JSON split across several text blocks | `idea` | Only if telemetry shows `structured_appended` doubling tokens often |

---

## 8. Evaluation and quality ideas

| Idea | Status | Notes |
|---|---|---|
| User-side degradation metrics | `proposed` | Task success vs `none`, truncation rate, token overhead, client overflow, added latency, withheld rate, cost per task, extra steps per task. |
| Report per tool, not one blended average | `proposed` | Summary-style servers would otherwise be hidden. |
| Guard comparison on a shared corpus | `planned` (Phase 3 pilot, Phase 6 full) | Tool metadata and tool results as separate groups; attacks at start, middle, end, across chunk boundaries; raw counts and confidence intervals in Phase 3; calibrated thresholds only in Phase 6. |
| Publish a reproducible benchmark of local prompt-injection guards on MCP traffic | `idea` | Could be a useful public artifact on its own. |

---

## 9. Enablers to build early

Small choices in current phases that keep the ideas above cheap later:

1. **Phase 3:** model registry file; minimal `guard doctor`; media policy and `not inspected` recording.
2. **Phase 4:** approval channel as a local protocol, not hard-wired to one front end.
3. **All phases:** `--json` output for CLI commands; keep the event schema versioned and documented as a public interface.

---

## 10. Open questions

- Which license (section 0)?
- Default media policy for untrusted servers: `taint` or `withhold`?
- Which client capabilities (block types shown to the model, hook support) hold for each target client today?
- Which UI technology, and does the tray app ship with the CLI or separately?
- How far to go on native-action coverage (hooks only, or also sandbox integration)?

---

## Change log

| Date | Change |
|---|---|
| 2026-11-15 | File created from design discussions (installation, cookbook, media inspection, UI, coverage, licensing, hardening). |
