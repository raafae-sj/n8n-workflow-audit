# n8n-workflow-audit

Static security and reliability checks for exported **n8n** workflows.

## The problem

n8n workflow JSON is easy to export and share, but it can carry things that should never leave the instance: bot tokens pasted into node parameters, public webhooks with no authentication, Execute Command nodes, plain-HTTP URLs and pinned data from a test run. Reading through a workflow by hand does not scale and misses the same things twice — this tool checks an export in one command and exits non-zero when something important is wrong.

## Demo

```
$ node bin/n8n-workflow-audit.js test/fixtures/risky-workflow.json

test/fixtures/risky-workflow.json  (Risky workflow)
  HIGH   secret-value                 Telegram Bot → parameters.token
         Telegram bot token found in a node parameter — move it to an n8n credential instead
  HIGH   secret-value                 pinData.Telegram Bot.0.json.header
         Bearer token found in pinned data — clear pin data before exporting the workflow
  HIGH   execute-command-node         Run script → type
         Execute Command runs arbitrary shell commands on the n8n host — check this node is intended and its input is trusted
  MEDIUM secret-parameter             Pinned secret → parameters.options.password
         The "password" field contains a literal value — use a credential or an expression instead
  MEDIUM webhook-without-auth         Public Webhook → parameters.authentication
         Webhook has no authentication — anyone who knows the URL can trigger this workflow
  MEDIUM plain-http-url               Plain HTTP call → parameters.url
         Plain http:// URL to status.example.org — use https://
  MEDIUM code-reads-environment       Read config → parameters.jsCode
         Code node reads the host environment — env values can end up in output or logs
  LOW    http-without-error-handling  Plain HTTP call → onError
         HTTP Request node stops the workflow on a failed request — set onError (Continue on Fail) or retryOnFail

1 workflow(s), 8 finding(s): 3 high, 4 medium, 1 low
```

The secret values themselves are never printed — only the rule, the node and the field.

## What it checks

| Rule | Severity | Looks for |
|---|---|---|
| `secret-value` | high | Telegram bot tokens, Tailscale keys, GitHub tokens, AWS keys, `Bearer` tokens in parameters or `pinData` |
| `secret-parameter` | medium | Literal `password` / `token` / `secret` / `api_key` fields |
| `execute-command-node` | high | Any Execute Command node |
| `webhook-without-auth` | medium | Webhook node with `authentication` missing or `none` |
| `plain-http-url` | medium | `http://` URLs outside loopback |
| `code-reads-environment` | medium | Code node using `process.env`, `$env` or `os.environ` |
| `http-without-error-handling` | low | HTTP Request node with no `onError` and no `retryOnFail` |

Full descriptions and false-positive notes: [docs/rules.md](docs/rules.md). `--list-rules` prints them too.

## Usage

```bash
# one export, or several
node bin/n8n-workflow-audit.js workflow.json
node bin/n8n-workflow-audit.js exports/*.json --json

# fail only on medium or above
node bin/n8n-workflow-audit.js workflow.json --fail-on medium

# CI use: never fail the job, just print the report
node bin/n8n-workflow-audit.js workflow.json --fail-on never

# list the rules
node bin/n8n-workflow-audit.js --list-rules
```

**Install:** needs Node.js 18 or newer and has **no dependencies**.

```bash
git clone https://github.com/raafae-sj/n8n-workflow-audit.git
cd n8n-workflow-audit
npm test
npm link        # optional: gives you the n8n-workflow-audit command
```

### Options

| Option | Meaning |
|---|---|
| `--json` | machine-readable output: `{ results: [...], summary: {...} }` |
| `--fail-on <level>` | exit 1 when a finding is at or above `high` (default), `medium`, `low`, `info`, or use `never` |
| `--list-rules` | print the rules and exit |
| `--help` | usage |

Exit codes: `0` no finding at the threshold · `1` finding at the threshold · `2` bad usage or unreadable file.

## How it works

```
workflow JSON → parse → each rule inspects nodes / parameters → findings → text or JSON report → exit code
```

- `src/rules.js` — the rules. Each is `{ id, severity, title, run(workflow) }` and returns plain finding objects.
- `src/audit.js` — validates the workflow shape, runs every rule, sorts findings by severity, summarises.
- `src/report.js` — text and JSON output.
- `bin/n8n-workflow-audit.js` — argument parsing and exit codes.
- `test/` — node:test suite with `clean` and `risky` workflow fixtures.

## Tests

```bash
npm test        # node --test
```

21 tests: the clean fixture must report nothing; the risky fixture must trigger every rule on the right node; each rule's edge cases (loopback http, expressions, auth options, error handling); findings must never repeat a secret value; CLI exit codes and JSON output. CI runs them on Node 18, 20 and 22.

## What is unfinished / limitations

- **Static analysis only.** It does not look inside n8n credentials (by design — they are not in the export) and cannot see whether a webhook URL is guessable.
- Rule set is v0.1: no rules yet for sub-workflows, error workflow settings, or database nodes.
- Findings are matched by pattern, so a fake token in a test fixture will still be reported.
- It does not talk to a running n8n instance (yet) — export the workflow and pass the file.

## What I did myself and where AI helped

I run n8n for R.F.X. and needed the same checks I kept doing by hand. This first version was written by my AI assistant Spark in my GitHub engineering session; the rules come from real problems I hit (secrets in exported JSON, the public Funnel incident, n8n conventions like Continue on Fail). I review every repository before it is published.

## One thing that failed and how it was solved

The first Telegram-token regex ended with a word boundary (`\b`) after exactly 35 characters, so a 39-character test token did not match at all. The fixture test caught it; the pattern now uses `{35,}` so longer variants match too.

## Licence

MIT — see [LICENSE](LICENSE).
