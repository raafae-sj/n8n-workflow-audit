# Rules

Every rule has a severity: `high`, `medium`, `low` or `info`. The CLI exits 1 when a finding is at or above `--fail-on` (default `high`).

| Rule | Severity | What it looks for | Why it matters |
|---|---|---|---|
| `secret-value` | high | Credential-shaped strings in node parameters or `pinData`: Telegram bot tokens, Tailscale keys (`tskey-…`), GitHub tokens, AWS access keys, `Bearer` tokens | Exported workflow JSON is copied into repos, chats and tickets. A token in the JSON is a leaked token |
| `secret-parameter` | medium | A field named `password`, `token`, `secret`, `api_key`, `access_key`, `auth_token` or `bot_token` with a literal value (expressions `{{ }}` and `$…` are ignored) | Literal values should be n8n credentials or expressions so they are not stored in the workflow file |
| `execute-command-node` | high | Any `Execute Command` node | It can run shell commands on the n8n host. An injected input becomes remote code execution |
| `webhook-without-auth` | medium | A `Webhook` node whose `authentication` is missing or `none` | Anyone who knows the URL can trigger the workflow |
| `plain-http-url` | medium | An `http://` URL in a node parameter (localhost, 127.0.0.1, ::1, 0.0.0.0 and host.docker.internal are ignored) | Credentials and data travel unencrypted |
| `code-reads-environment` | medium | A `Code` node whose code uses `process.env`, `$env` or `os.environ` | Environment variables on the n8n host can end up in node output or logs |
| `http-without-error-handling` | low | An `HTTP Request` node with no `onError` other than `stopWorkflow` and `retryOnFail` not set | One failed request stops the whole workflow |

## How to read a finding

```
HIGH   secret-value   Telegram Bot → parameters.token
       Telegram bot token found in a node parameter — move it to an n8n credential instead
```

- The rule id and severity come first.
- The node name and the path inside it (`parameters.token`) come next.
- **The secret itself is never printed.** The report says what kind of value it looks like and where it is.

## False positives

- A test fixture value still matches the patterns — expected. Keep test values out of real exports or add `--fail-on never` in that job.
- `secret-parameter` ignores anything that is an expression (`{{ $json.token }}`) or starts with `$`.
- `plain-http-url` ignores loopback addresses for local services.
