# tsgate runbook

Every symptom below is something you can see from `/metrics` and the audit log without
attaching a debugger. That is the point of both.

## Triage in one minute

```bash
curl -s http://tsgate/healthz          # process alive?
curl -s http://tsgate/metrics | jq .   # error_rate, abort_rate, mean_latency_ms
tail -f tsgate-audit.jsonl | jq -c 'select(.status >= 400)'
```

Three numbers tell you which half of the system is unhappy:

| Signal | Reading |
|---|---|
| `error_rate` climbing | the upstream, or the gateway's link to it |
| `abort_rate` climbing | the callers — timeouts or people giving up mid-answer |
| `mean_latency_ms` climbing, others flat | the upstream is slow but working |

`error_rate` counts 5xx only. A 4xx is the gateway doing its job, and folding refusals into an
error rate makes the dashboard useless during a policy change.

---

## Callers get 401 `unidentified`

The gateway could not resolve the caller from the connection.

1. Is the caller actually on the tailnet? `tailscale status` on their device.
2. Is the gateway on the tailnet? Its node should appear in the admin console under the
   `hostname` from `config.json`.
3. Did the auth key expire? The state in `state_dir` should survive restarts. If it was deleted
   or the key was single-use and rotated, re-run with a fresh `TS_AUTHKEY`.
4. Is the caller a **tagged** node? Tagged devices have no human owner. `tsgate` falls back to
   the first ACL tag as the identity, so the tag needs its own rule in `config.json` — e.g.
   `{"login": "tag:ci", "allowed_models": ["gpt-4o-mini"], "tokens_per_hour": 50000}`.

**Never "fix" this by trusting a header.** If it becomes tempting, the answer is a tag and a
rule, not a bypass.

---

## Callers get 403 `deny_unknown_identity`

They are on the tailnet, they just have no rule. This is the fail-closed path working.

Add a rule and restart. There is no hot reload; config changes are a restart, and restarts are
graceful (in-flight streams get 30 seconds).

---

## Callers get 429 `deny_quota`

The identity spent its hourly budget.

```bash
jq -c 'select(.login=="alice@example.com" and .tokens>0) | {time,model,tokens}' tsgate-audit.jsonl | tail -50
```

Budgets are **per-process and in-memory**. A restart clears them. If you are running more than
one replica, each has its own counter and the effective budget is N times what the config says —
that is a known limit, not a bug to hunt.

---

## Callers get 502 `upstream_error`

The gateway could not reach the model API at all.

1. `curl -sS -o /dev/null -w '%{http_code}\n' $UPSTREAM_BASE_URL/v1/models -H "Authorization: Bearer $TSGATE_UPSTREAM_API_KEY"`
2. If that works from the host but the gateway still fails, check `upstream_base_url` — it must
   be an **origin** (`https://api.openai.com`), not a full endpoint path. The inbound path is
   appended to it, so a base URL ending in `/v1` produces `/v1/v1/chat/completions`.
3. Check the key has not been revoked. A revoked key usually surfaces as a forwarded 401 rather
   than a 502, so a 502 more often means DNS, egress, or TLS.

---

## Callers get 504 `upstream_timeout`

The upstream did not start responding within `response_header_timeout`.

This bounds *time to first byte only*, never the length of a generation. If you are tempted to
raise it because long answers are being cut off, that is not what is happening — a long
generation cannot trip this timeout once the first byte has arrived. Look at the upstream's
status page instead.

---

## `abort_rate` is high but `error_rate` is flat

Callers are hanging up mid-stream. This is the failure mode with no error anywhere, which is why
it has its own counter.

```bash
jq -c 'select(.aborted) | {login,model,duration_ms,tokens}' tsgate-audit.jsonl | tail -50
```

- **Aborts clustered at a round duration** (30s, 60s) — a client-side timeout, not a user. Find
  whose HTTP client it is and raise it; streaming responses legitimately outlive default
  timeouts.
- **Aborts spread across durations** — real people closing tabs. Worth knowing, not worth paging.
- **Aborts with high `tokens`** — expensive abandonment. This is the money-losing case the
  gateway exists to make visible.

Aborted requests are still charged against the budget. That is intentional: the tokens were
generated. If usage looks higher than the answers people received, this is why.

---

## Streaming feels laggy — answers arrive all at once

The gateway flushes every SSE frame, so if output arrives in one lump the buffering is almost
always downstream of it:

1. Test with `curl -N` (disables curl's own buffering). If `curl -N` streams smoothly, the
   gateway is fine.
2. Anything in front of the gateway — an ingress, a corporate proxy — may be re-buffering.
   `tsgate` is designed to be reached directly over the tailnet; putting a buffering proxy in
   front of it defeats streaming.

---

## Restarting safely

`SIGINT`/`SIGTERM` triggers a graceful shutdown with a 30-second drain, so in-flight generations
finish rather than being cut off mid-sentence.

What a restart loses: in-memory token budgets, and nothing else. Tailnet identity state lives in
`state_dir`, so the node does not need re-authorising.
