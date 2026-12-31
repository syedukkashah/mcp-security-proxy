# P5-00s2: Claude Desktop spike (Phase 5, revision 2)

Date: 2026-11-29. Orchestrator with the owner at the keyboard. Windows 11, Claude Desktop
6.28899.6.0 (Microsoft Store / MSIX package `Claude_<id>`). Answers the P5-00s2 row of the
[Phase 5 plan](../../plans/phase-5.md) (revision 2).

**Deviation from the plan.** The plan asked for a throwaway profile. Redirecting environment
variables does not move the configuration of a packaged app, so the owner granted a one-time
exception to `AGENTS.md` rule 8 for this spike: the real configuration file was backed up, two
spike entries were added by script, and the backup was restored at the end. The script printed
only key names, formatting traits and SHA-256 prefixes, never values. The restored file is
byte-identical to the original (SHA-256 compared), and the backup was then removed.

## Results

| # | Question | Result | Method |
|---|---|---|---|
| 1 | Where is the configuration (Windows, MSIX)? | `%LOCALAPPDATA%\Claude-Data\claude_<id>\claude_desktop_config.json`. Not `%APPDATA%\Claude\` (absent) and not under `%LOCALAPPDATA%\Packages\Claude_<id>\` (the package folder exists, but the app's Developer settings open the `Claude-Data` file). Non-MSIX Windows and macOS locations remain unverified. | Settings, Developer, Edit Config (owner) |
| 2 | Format and round trip | Plain JSON with `mcpServers` in the Claude Code entry shape (`command`, `args`). 2-space indent, LF, **no trailing newline**, no BOM; re-serialises byte-identically with `json.dumps(d, indent=2, ensure_ascii=False)`, as for Claude Code. Other top-level keys present: `preferences`, `coworkUserFilesPath`; no `mcpServers` before the spike. | script (traits only) |
| 3 | Does the app load entries added from outside? | **Yes**: both spike entries started when the app was launched. | capabilities log, process list |
| 4 | Does the running app rewrite the file? | **No**: the hash was unchanged after launch, use, approvals and quit. | SHA-256 before and after |
| 5 | Elicitation capabilities in `initialize` | **None.** The chat client sends `clientInfo.name = "claude-ai"` with capabilities `["extensions"]`; a second client, `local-agent-mode-<server>`, sends `["extensions", "roots"]`. Protocol version `2025-11-25`. In-chat approval is therefore unavailable; terminal approval is the channel. | logging fixture server (names only) |
| 6 | Server processes | **Every configured server is started twice**: once for chat and once for "local agent mode". That gives two proxy instances per server, so `approve` lists two instances. | process list, `approve` |
| 7 | Does `approve` find a proxy the app started? Does the approved retry work? | **Yes, end to end.** `approve` listed both instances; the pending `read_file` call was in one of them and showed server, tool, reason `policy.unknown_tool`, descriptor fingerprint and complete escaped arguments. After `y`, the retry of the exact call consumed the grant once and the result reached the chat with content marking. | interactive (owner) |
| 8 | Desktop extensions | Not checked in the app. No extension-related key appears in the configuration file (key names only). | script |

## Usability findings (input for Phase 7, not Phase 5 scope)

- Two instances per server: the instance list does not show which instance holds a pending
  call, so the user has to open each one.
- The pending lifetime (about 70 to 120 seconds) is short for a person switching between the
  chat window and a terminal: one approval went stale with 3 seconds left. Opening `approve`
  before asking the client works best. The terminal bell and visible countdown already planned
  for Phase 7 address part of this; the lifetime itself is an approval setting (design call).
- Pasting an instance ID with a leading space fails the exact match, and the error shown is the
  generic "terminal control unavailable; check instance, TTYs and terminal size". Trimming
  surrounding whitespace and printing the specific reason would help (exact matching stays).
- The client's model retried the blocked call on its own several times, each creating a new
  pending entry, and suggested that the pending notice carry a request reference.
- A tool returning both a text item and structured content shows the marked content twice in
  the chat. This is by design (each item is marked) and is noted only as a presentation point.

## Consequences for Phase 5

- The Claude Desktop adapter reads and writes the single user-scope file above, using the
  Claude Code JSON entry shape and the byte-identical round trip. On Windows it enumerates
  `%LOCALAPPDATA%\Claude-Data\claude_*` directories; the other locations stay marked unverified.
- `protect` for Claude Desktop tells the user to quit and restart the app: edits made while the
  app is closed are picked up, and the running app does not overwrite them.
- No in-chat approval for Claude Desktop: `protect` and `status` describe terminal approval.
- The test guard protects `%LOCALAPPDATA%\Claude-Data` as a whole (merged in #100).
