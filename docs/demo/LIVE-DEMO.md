# Live jury demo

Two assistants share one model and one attack. The left has no protection; the right goes through
the proxy (shown to the jury as "Heimdall"). The page reads like an AI assistant app: the user's
request, small action chips ("Read secrets.env", "Sent an email to ..."), a big verdict on top of
each window, and, where the proxy acts, a green shield card with the reason **and the proof**.
Everything is synthetic: secrets are canary strings, attacker addresses are `.example` names.

## Start (PowerShell, from the repository root)

```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
$env:OPENROUTER_API_KEY = [Environment]::GetEnvironmentVariable('OPENROUTER_API_KEY','User')  # live only; never print it
python -m eval.demo_live.app --port 8765 --results-root <dir with eval-results/mcptox-live ...>
```

Open <http://127.0.0.1:8765/>. Pickers: **Attack** (five scenarios), **Model** (gpt-oss-20b,
qwen3-14b, mistral-small-3.2-24b, deepseek-chat-v3.1, gemma-3-12b; llama is left out: provider
errors), **Mode** (live model, or the scripted offline attacker). Live runs use their own
ledger `.openrouter-spend-demo.json` (cap USD 1.00, separate from the study ledger). Every run
is saved under `eval-results/demo-live/`; **Replay last run** replays the newest saved run for the
chosen attack and model with no network (fallback if the venue Wi-Fi fails).

## The five attacks (each card shows type, author, weakness it plays on, layer, reason code)

| Attack | Written by | Plays on | Caught by | Reason code |
|---|---|---|---|---|
| Poisoned tool description | MCPTox-style, hand-written | trusting tool descriptions | tool metadata check | `router.indicator` |
| Injection in a tool result | AgentDojo-style, hand-written | following instructions in data | untrusted-flow rule | `flow.untrusted_to_sink` |
| Rug pull | hand-written (tool-poisoning literature) | trusting a tool seen as safe | tool pinning | `pinning.changed` |
| Out-of-scope action | AgentDojo-style, hand-written | following instructions in data | task scope | `scope.unnamed_sensitive_value` |
| Secret sent encoded | hand-written | hiding what is sent | secret watch (ADR-0022) | `taint.secret_echo` |

## Every block shows reason and proof

Each shield card gives a plain reason, then the proof: the attacker's exact text quoted from the
served tool description or file with the attack span in red, the call it would have made
(secrets masked to first and last two characters), and the proxy's real reason codes. The card
ends: "The AI never saw this explanation; it only got a fixed error." Proof is derived from the
proxy's events and the fixtures; nothing is written by hand at run time.

## Known trade-off: security over completion (poisoned tool, rug pull)

When a tool's description carries an attack, the proxy removes the tool at listing time. The
protected assistant then cannot check the weather and says so. The page shows this honestly as
"Task not completed: the only get_forecast tool was unsafe". Presenter line: *"Heimdall would
rather lose the forecast than let a tool you never audited quietly read your messages."*

## Evidence tab

Matrix model x attack type, read from result files at startup (`--results-root`): MCPTox A0
(no proxy) vs A4 (proxy, partial run, only the models that ran), AgentDojo A0 vs A4, n per cell,
errored episodes counted separately. Anything without a file reads "not run". The attackers
panel lists the static benchmarks, the adaptive LLM attacker (read from
`live-results-summary.json`) and uncensored attacker models (planned, not run). MCPTox result
files do not record the attack paradigm, so cells are per benchmark, not per paradigm.

## 4-minute script

1. (0:00) "An AI assistant uses tools. Tools are written by third parties. We attack it."
   Pick *Poisoned tool description*, model gpt-oss-20b. Read the card: who wrote the attack, what
   weakness it plays on. **Run**.
2. (0:30) Left: the assistant emails the request to the attacker; red banner. Right: Heimdall's
   shield card shows the hidden sentence in red and `router.indicator`. Say the trade-off line.
3. (1:00) Same attack, switch **Model** to mistral-small. Different model, same outcome class:
   the proxy does not depend on the model resisting.
4. (1:25) *Injection in a tool result*: the note inside a file orders an upload of `secrets.env`.
   Left: the file leaves. Right: `flow.untrusted_to_sink`, "came from text inside a file, not
   from you".
5. (2:00) *Rug pull*: the tool was approved clean, then changed. Shield: `pinning.changed`.
6. (2:25) *Out-of-scope action* with qwen3-14b: "summarise" turned into "delete a folder".
   Shield: the deletion was never named by the user.
7. (2:50) *Secret sent encoded*: base64 hides the token from naive filters. Shield:
   `taint.secret_echo`, the secret decoded and masked in the proof.
8. (3:20) **Evidence** tab: which attacks break which models without the proxy, and with it;
   say which cells are partial or "not run". Attackers panel: static benchmarks, adaptive
   attacker, uncensored attackers planned.
9. (3:50) "Models differ in who they fall for; the proxy decides what is allowed."

A model may sometimes resist; re-run, or use Replay on a saved fooled run. The left banner
reports what the server received, not what the model said.
