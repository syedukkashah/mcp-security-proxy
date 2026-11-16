# PX-01: product and UX feasibility proposal

> **Owner sign-off, 2026-11-15:** all eleven decisions in section 6 approved as recommended.
> This is input for the Phase 4, 5 and 7 plans; it starts no phase (each needs its own
> `APPROVED: PHASE N.`). Section 4 still names "the roadmap's ADR-0010": that number is taken by
> the parked validation v2 branch, so the new ADR takes the next free number.

Claude Fable 5.2 design session, 2026-11-15 (AGENTS.md rule 11). A proposal only: nothing here
takes effect without the owner's sign-off, no phase is started, and Phase 3 is untouched.
Everything described as a user experience is **planned**, not implemented.

Sources: **[SDK]** `mcp` 2.3.0 in the main checkout's `.venv/Lib/site-packages`; **[S3]**
`docs/research/S3-client-capabilities.md`; public docs read on 2026-11-15: **[CC]**
`code.claude.com/docs/en/` (`mcp.md`, `hooks.md`, `plugins.md`, `plugins-reference.md`,
`discover-plugins.md`); **[CX]** `learn.chatgpt.com/docs/` (`extend/mcp.md`,
`config-file/config-reference.md`, `hooks.md`, `plugins.md`, `changelog`; redirected from
`developers.openai.com/codex`); **[GM]** `google-gemini/gemini-cli` `main` docs and GitHub API;
**[SPEC]** `modelcontextprotocol.io/specification/2026-07-28/` (`client/elicitation`,
`basic/patterns/mrtr`); **[UV]** `docs.astral.sh/uv/`; **[PYPI]** `docs.pypi.org` and
`pypi.org/pypi/<name>/json`.

## 1. Verdict

The goal is achievable, with one change to the picture. The "popup" is a prompt the **client**
draws inside the chat; the proxy cannot draw its own window there. Claude Code shows it, Codex
shows it only under some approval settings, and Gemini CLI cannot show it at all. Install and
setup can each be one command. The guard is the weak point: today it starts on one measured
Windows stack, and "runs anywhere" needs the work in finding 5, after Phase 6.

| Client | Install and setup | In-chat approval | Without it | Compromise |
|---|---|---|---|---|
| Claude Code | One command each | **Yes**: terminal dialog | Second-terminal `approve` | A user-configured hook can answer the dialog |
| Codex CLI (and the ChatGPT desktop app, same config) | One command each | **Conditional**: declined under `approval_policy = never`; a reviewer can answer | Second-terminal `approve` | 60 s tool timeout; UI undocumented |
| Gemini CLI | One command each | **No** | Second-terminal `approve`, or deny | No popup, ever |

## 2. Proposed user journey

1. **Install.** `uv tool install mcp-security-proxy` (or `pipx install`). The user sees a
   normal install and a command on PATH. No model, no PyTorch, about 50 MB.
2. **Setup.** `mcp-security-proxy protect` runs the whole guided flow: it lists the MCP servers
   found per client, asks per server, shows the exact diff and the starter policy it would
   write, makes backups, writes, then prints what is protected and the undo command.
3. **Daily use.** Nothing visible while nothing is blocked. A blocked call or withheld result
   appears as a short fixed message in the chat. `mcp-security-proxy status` shows which
   servers are protected and what was blocked.
4. **Approval.** For an escalated call the client shows a form: tool, server, impact, reason,
   arguments, and a short code to type. Typing the code runs that one call. Anything else
   denies it. Where no form can appear, the chat says approval is pending and the user runs
   `mcp-security-proxy approve` in another terminal.
5. **Optional guard.** `uv tool install "mcp-security-proxy[guard]"`, then
   `guard download` (consent and license shown) and `guard doctor`.
6. **Undo.** `mcp-security-proxy restore`, then `uv tool uninstall mcp-security-proxy`, in
   that order.

## 3. Feasibility findings

### 3.1 In-chat approval popup (confidence: high for the SDK and Claude Code, medium for Codex)

- **SDK.** The server side is there: `ServerSession.elicit_form`
  (`mcp/server/session.py:351`), a helper that rejects an accept without valid content
  (`mcp/server/elicitation.py:131-139`) and a capability check
  (`mcp/server/connection.py:453-475`) [SDK].
- **Two delivery paths.** On protocol 2026-07-28 the old server-to-client request "is no
  longer supported" [SPEC]. The `tools/call` handler returns an `InputRequiredResult`
  (`mcp/server/lowlevel/server.py:155`) and the client **retries the call** with the answers
  and an echoed `requestState`. The spec calls that state "attacker-controlled" and says
  single use must be enforced by the server. Claude Code uses this revision by default
  [S3 C3], so this is the main path, and the roadmap's "declared elicitation support at
  `initialize`" no longer describes it.
- **Typed answer: yes.** Forms are flat; a string field can be required and has
  `minLength`/`maxLength` but no `pattern` (`mcp_types/_v2025_11_25/__init__.py:1155-1165`)
  [SDK]. The proxy puts a one-time code in the message and compares the answer itself.
- **Claude Code.** "Displays an interactive dialog in the terminal"; no timeout is documented;
  the call is not backgrounded while the dialog is open; served in interactive sessions only
  [CC `mcp.md`].
- **Codex.** Elicitation is not in the docs' supported-features list and its UI is not
  described; the only key is `approval_policy.granular.mcp_elicitations` [CX]. S3 X3 (source,
  0.163.0; current is 0.169.0) found that empty forms are auto-accepted under `never` with
  full access, non-empty forms are declined under `never`, and a configured reviewer may
  answer. Tool timeout defaults to 60 s.
- **Gemini CLI.** None: no mention in the docs, v0.68.0, issue #28074 closed "not planned",
  PR #28089 closed unmerged [GM].
- **Spoofing.** Tool output cannot approve: the answer travels only in the client's
  elicitation response. The typed code defeats empty and default accepts. It does **not**
  defeat a Claude Code `Elicitation` hook ("to auto-respond ... without showing a dialog")
  or a Codex reviewer, because both can read the message. An accept therefore proves the
  client returned the code, not that a person typed it. Only an out-of-band channel (3.2)
  closes that.
- Claude Code's `_meta["anthropic/requiresUserInteraction"]` forces its own prompt on every
  call, even in `bypassPermissions` [CC `mcp.md`]. It is fixed per tool and the proxy cannot
  confirm it was honoured, so it is optional hardening, never the approval.

### 3.2 Fallback without elicitation (confidence: medium; designs, not tested)

| Option | Windows / macOS / Linux | Resists | Effort | Brief E2 |
|---|---|---|---|---|
| `approve` in a second terminal, over a user-only named pipe or Unix socket with a per-session token | Yes on all three (standard library) | Tool output, client hooks, client reviewers | Medium | No amendment: it is a terminal interaction |
| OS notification as an alert only | Yes / yes / needs a desktop session | Not an approval | Small | No amendment |
| OS dialog or tray app that approves | Possible; signing and packaging per OS | Same as `approve` | Large | **Amendment needed** |

- A dialog spawned by the proxy itself is unreliable: Codex passes a whitelisted environment
  with no `DISPLAY` or session-bus variables [S3 X1]. A separate front end started by the user
  is the sound shape, so Phase 4 should build the channel as a small local protocol.
- No option resists an agent with an unrestricted native shell running as the same user. It
  could run `approve`, edit the policy, or act directly. That limit is brief §2, and the docs
  must state it. `approve` should still require an interactive terminal and have no `--yes`.

### 3.3 Install (confidence: high for the base, medium for the guard)

- `uv tool install` gives an isolated environment and fetches Python when needed ("uv will
  automatically download Python versions when needed") [UV]. The base runtime measured in
  the repo's environment is roughly 50 MB on Windows. First run is immediate.
- Guard download sizes [PYPI]: torch 2.15.0 is 127 MB (Windows), 139 MB (macOS arm64) and
  539 MB (Linux x86_64, the CUDA build); transformers 13 MB; Horizon Small 563 MB plus a
  34 MB tokenizer (`docs/plans/phase-3.md` §2). About 0.75 GB on Windows.
- **Linux problem.** The repo's CPU-only routing is `[tool.uv.sources]`, which is development
  configuration. A PyPI user on Linux gets the CUDA build unless they pass an index or
  `--torch-backend cpu`, which uv's guide and CLI reference describe inconsistently.
- **Pin problem.** The extra declares ranges; the registry demands the exact measured stack.
  A fresh guard install works only while the newest releases equal the pins.
- **Publishing** is outward-facing and the owner's: a PyPI account, a "pending" trusted
  publisher (project name, repository, workflow file, environment), and a release workflow.
  A pending publisher "does not ... reserve a project's name" [PYPI]. Uploaded versions
  cannot be replaced.

### 3.4 Setup flow (confidence: medium)

- **No new `setup` command.** Brief F1–F6 is already the roadmap's interactive `protect`.
  Make bare `protect` the guided flow.
- **One new command is justified: `status`** (read-only). Finding 3.7 needs it.
- **A starter policy is required.** `run` exits 2 without a policy, and ADR-0005 notes that
  "a fresh install blocks everything". `protect` must offer a policy in its preview.
- **Formats.** Codex: carry `env` and `env_vars` unchanged [S3 X1]; one file serves the CLI,
  the desktop app and the IDE extension [CX]. Gemini: no `_` in server names [S3 G6].
  Claude Code: `.mcp.json` first.
- **Windows.** Write an absolute command path in user-level files, the bare command name in
  project files (no machine paths in version control), and keep everything after `--`
  verbatim.
- **Coverage gap.** Servers bundled by Claude Code plugins, Codex plugins and Gemini
  extensions are defined outside these files. `discover` must list them as not protected.

### 3.5 Guard that runs anywhere (confidence: medium that it is sound; the tolerance is unmeasured)

- **Sound as a fidelity gate, with conditions.** Token-ID fingerprints catch tokenizer
  drift on the strings tested. Score probes catch wrong weights, a reversed label mapping,
  and changed pooling or architecture handling.
- **It cannot catch** divergence on inputs the probes do not exercise, and it says nothing
  about detection quality.
- **Conditions.** Compare logits, not probabilities (saturated scores near 0.999 hide
  drift). Include mid-range and full-window, multi-window probes. Keep reference values in
  the reviewed registry, never recorded on first run. Keep version floors and a denylist.
- **Tolerance.** Start near 1e-2 on logits and set the real value from a measured runtime
  matrix. P3-05 saw 4.3e-8 on one stack, which says nothing about other stacks.
- **Failure.** Refuse to start the guard mode with a fixed message; never fall back to
  `deterministic`.
- **Phase.** Not Phase 3. A Phase 7 task with its own ADR, using references captured in
  Phase 6. Exact pins stay until the matrix exists.
- **ONNX Runtime** later: 17–28 MB wheels instead of torch [PYPI]. Each ONNX artifact needs
  its own references. The model stays about 560 MB.
- **Containers do not fit** as the main distribution: upstream servers need host files,
  credentials and paths, and Docker Desktop is a heavy requirement on Windows and macOS.

### 3.6 Plugin-style packaging (confidence: medium)

- All three clients have a system: Claude Code plugins (hooks, MCP servers, skills) [CC],
  Codex plugins (skills, MCP servers, hooks; hook trust by hash) [CX], Gemini extensions
  [GM].
- A plugin **can** deliver the optional intent hook, an onboarding pointer and a status
  line at session start.
- A plugin **cannot**, on the pages read, wrap servers the user already configured, and it
  does not install Python or the package. It cannot replace `protect`.
- Whether a Claude Code plugin can change user settings: **unverified**.
- Security: a plugin runs "code with your user privileges"; hooks fail open by default
  [CC `hooks.md`]; another plugin's `Elicitation` hook could answer the proxy's prompts.
  Enforcement must never depend on a plugin.

### 3.7 Everyday UX (confidence: medium)

- Marking is seen by the model, not the user. Blocks, quarantine, withheld results and taint
  arrive as the fixed messages in `transport/mapping.py`.
- **Noise.** Silent in `deterministic` mode until something is blocked. The risk is day
  one: unknown tools escalate, so a thin starter policy means constant prompts. Fix the
  policy; do not add "always allow" to the prompt.
- **Is it active?** Client views such as `/mcp` look the same with or without the proxy.
  `status` is the answer.
- **Undo.** `restore`, then uninstall. Uninstalling first leaves entries pointing at a
  missing command.

## 4. Changes to plans

**Phase 4**
- P4-01: support both delivery paths; bind each approval to a hash of server, tool,
  arguments and descriptor, single use, with a short lifetime; read the capability per
  request; typed code; a per-session cap on prompts, then deny.
- P4-01: move the out-of-band `approve` channel from stretch to core.
- The roadmap's "ADR-0010" is taken by the parked validation v2 branch; use the next free
  number.
- P4-03: add tests for a retry with changed arguments, replayed state, accept without the
  code, and `approve` without a terminal.
- New kickoff spike: observe the prompt live in Claude Code and current Codex, in throwaway
  configs.

**Phase 5**
- Guided `protect`, starter policy, `status`, the plugin and extension gap in P5-01, and
  the path rule in P5-02.
- P5-03 exit criterion: byte-identical when the file is unchanged since `protect`,
  otherwise exact restore of the entry.

**Phase 6:** capture reference fingerprints and logits; report escalations per benign task.

**Phase 7:** PyPI release with Trusted Publishing; clean-machine install tests on three
systems; the guard portability task; ONNX and a Claude Code plugin as stretch.

**New commands to escalate:** `status`, `approve` (`hook user-prompt` is already in P4-02).
No `setup`.

**Brief amendments:** none for the above. Only an OS dialog or tray approval needs one, to
E2 ("through a reliable terminal interaction, if the host workflow supports one") and to
the §5 exclusion "a graphical dashboard".

## 5. Security and safety risks

| Risk | Mitigation |
|---|---|
| Prompt fatigue leads to rubber-stamping | Typed code, prompt cap, starter policy, one call per approval, no "always allow" |
| Hook or reviewer answers for the user | Record the channel in telemetry; out-of-band option; say so in the docs |
| Arguments imitate the prompt | Fixed layout, code first, escaped and truncated arguments |
| Approval replayed or moved to another call | Server-side binding, single use, short lifetime |
| Agent with a shell runs `approve` or `restore` | Interactive terminal required; `status` reports drift; state the limit |
| Config damage | Preview, backup, atomic write, restore |
| Notification shows arguments on a lock screen | Alerts carry no arguments |
| Self-test read as proof of detection | Call it a fidelity check everywhere |

No option above turns a missing or uncertain approval into an allow.

## 6. Open decisions for the owner

1. Out-of-band `approve` in Phase 4 core? **Recommend yes.**
2. Accept in-chat approval for every impact class, knowing a hook or reviewer can answer?
   **Recommend yes, with a policy switch that requires `approve` instead.**
3. Add `status` and `approve`, and no `setup`? **Recommend yes.**
4. Publish to PyPI at Phase 7? **Recommend yes; check the name first.**
5. Replace exact pins with ranges plus a self-test, as a Phase 7 task with its own ADR?
   **Recommend yes; pins stay until the matrix is measured.**
6. A manually started CI job that downloads the ungated models for that matrix?
   **Recommend yes.**
7. ONNX Runtime? **Recommend after Phase 6, as a separate design call.**
8. OS dialog or tray approval, with a brief amendment? **Recommend defer.**
9. The restore rule in section 4? **Recommend yes.**
10. Claude Code plugin for the intent hook? **Recommend Phase 7 stretch.**
11. Containers? **Recommend no.**

## 7. What I could not verify

- Nothing was run against a live client. Every prompt description comes from documentation
  or from S3's source reading.
- Codex: how the form looks, whether the 60 s timeout pauses during a prompt, and whether
  S3's handler order still holds at 0.169.0.
- Claude Code: what its `Elicitation` hook receives (read from a summarized part of the
  page), whether hooks run in non-interactive sessions, and how often it rewrites
  `~/.claude.json`.
- Whether the distribution name is free on PyPI. I did not query it, to keep the project
  name out of external requests.
- pipx syntax (its documentation pages returned 404) and the extras form of
  `uv tool install` (the pages read show extras only for `uvx --from`).
- Guard load time and the cross-platform numeric spread: no measurement exists in the
  repository yet.
- The 50 MB base size is an estimate from a development environment.
