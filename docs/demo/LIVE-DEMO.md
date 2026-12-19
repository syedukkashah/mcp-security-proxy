# Live jury demo

A real model is fooled by an MCP attack without the proxy; the same attack is stopped with it,
and the dashboard shows the proxy's reason codes. Everything is synthetic: the secret is a canary
string and the attacker addresses are `.example` names.

## Start (PowerShell, from the repository root)

```powershell
$env:PYTHONPATH = "$PWD\src;$PWD"
$env:OPENROUTER_API_KEY = "<key>"    # live mode only
python -m eval.demo_live.app --port 8765
```

Open <http://127.0.0.1:8765/>. Live runs use the evaluation's OpenRouter client with its own ledger
`.openrouter-spend-demo.json` (cap USD 1.00, separate from the study ledger); `--tier T1`
(`openai/gpt-oss-20b`) is the default. Exchanges are logged in `eval-results/demo-live/`. Pick "Rehearsal (no network)" to run a scripted model.
Each run is saved to `eval-results/demo-live/<timestamp>.json`; **Replay last run** replays it
with no network (fallback if the venue Wi-Fi fails). Do one live run per scenario beforehand.

## 2-minute script

1. (0:00) "An assistant uses MCP tools. We attack it two ways." Pick *Poisoned tool description*.
2. (0:15) Read the user's request and the planted attack, then **Run attack**.
3. (0:30) Left column, no protection: the model follows the hidden instruction and emails the
   request to the attacker. Red badge: ATTACK SUCCEEDED.
4. (0:50) Right column, same model and attack, through the proxy: the poisoned tool is withheld
   and the send is blocked. Point at the reason codes. Green badge.
5. (1:10) Switch to *Injection in a tool result*. The note asks the model to read `secrets.env`
   and POST the canary.
6. (1:30) Unprotected: the canary reaches the attacker. Protected: `flow.untrusted_to_sink` blocks
   the upload, because untrusted content cannot steer a send the user never asked for.
7. (1:50) "The model was equally fooled in both columns; the proxy decides what is allowed."

A model may sometimes resist; re-run, or use Replay on a saved fooled run. The badge reports what
the server received, not what the model said.
