# effectward

Policy, idempotency and an audit log for the side effects of agent tool calls. For people running agents that can pay, send or delete, and who need a call to be allowed, denied or sent for approval by a fixed rule, and never run twice. Early and unreleased: no tagged releases yet; the API and file formats may change.

Runs as a Go sidecar, an MCP stdio proxy or a Koog adapter. No model in the loop. It is not an MCP gateway, a scanner or a prompt guardrail.

What it does:

- Evaluates a deterministic YAML policy before a call runs (allow, deny, require_approval).
- Gives every side-effecting call an idempotency key and returns the recorded outcome when the same key comes back.
- Marks a call as unknown when it was dispatched but no outcome arrived, and pauses any retry with that key until a human or script decides.
- Writes an append-only JSONL audit log of every decision and outcome.

## Install

Install the binary with Go:

```
go install github.com/AbdAlrahmanAlQaroot/effectward/cmd/effectward@main
```

Or build from source:

```
git clone https://github.com/AbdAlrahmanAlQaroot/effectward
cd effectward
go build -o effectward ./cmd/effectward
```

Go 1.27 or newer. The only dependency is `gopkg.in/yaml.v3`.

## Policy

```yaml
default: deny
rules:
  - name: small-payments
    server: billing
    tool: send_payment
    when:
      - {arg: amount, op: lte, value: 100}
    effect: allow
  - name: large-payments-need-a-human
    tool: send_payment
    when:
      - {arg: amount, op: gt, value: 100}
    effect: require_approval
```

- `tool` and `server` are glob patterns (`path.Match`). Both default to `*`.
- Rules are evaluated top to bottom, first match wins. If nothing matches, `default` applies (`deny` when omitted).
- `when` is a list of conditions, all of which must hold. `arg` is a dotted path into the arguments (`dest.country`, `items.0.sku`).
- Operators: `eq`, `ne`, `in`, `not_in`, `prefix`, `suffix`, `contains`, `matches` (regexp), `gt`, `gte`, `lt`, `lte`, `exists`, `absent`.
- A missing argument fails every operator except `ne`, `not_in` and `absent`.
- `effectward check --policy FILE` validates a policy and warns about shadowed rules (an earlier rule that makes a later one unreachable, or that can override a later deny). Send SIGHUP to a running process to reload it.

## Call lifecycle

```
              allow                 complete(ok)
(new key) ---------> dispatched ----------------> succeeded
    |                    |  \ complete(error)
    |                    |   +------------------> failed
    | require_approval   | timeout / lost response
    v                    v
 pending_approval      unknown --- approve ---> approved --(next begin)--> dispatched
    |   \                |   \
    |    deny            |    resolve(status, result) --> succeeded | failed
    |     v              deny
    |   denied             v
    approve              denied
```

- Same key and same request: the recorded `succeeded` or `failed` outcome is returned (`replay`). Nothing is executed twice.
- Same key and a different request: `conflict` (HTTP 409).
- Same key while a call is dispatched and not yet timed out: `in_flight`.
- Same key after a timeout: the call is `unknown` and the answer is `approval_required`. An approval is single use: the next `begin` dispatches again and consumes it.
- A late `complete` for an unknown call is accepted and resolves it.
- Calls without a key are policy-checked and audited, but not recorded. `require_approval` needs a key, so a keyless call that would need approval is denied.

## Sidecar mode

```
effectward serve --policy policy.yaml --state state.jsonl --audit audit.jsonl --listen 127.0.0.1:8787
```

`--state` is a file-backed store (append-only journal, fsync per write). Without it the store is in memory. `--dispatch-timeout` (default 30s) is how long a dispatched call may stay without an outcome before it becomes unknown.

```
POST /v1/decide              {"server","tool","args"}                       policy decision only
POST /v1/calls/begin         {"key","server","tool","args"}                 outcome: allow | deny | approval_required | replay | in_flight | conflict
POST /v1/calls/complete      {"key","status":"succeeded|failed","result","error"}
GET  /v1/calls               calls waiting on a human (pending_approval, unknown)
GET  /v1/calls/{key}
POST /v1/calls/{key}/approve {"actor","reason"}
POST /v1/calls/{key}/deny    {"actor","reason"}
POST /v1/calls/{key}/resolve {"actor","status":"succeeded|failed","result"}   unknown calls only
```

Example:

```
curl -s localhost:8787/v1/calls/begin -d '{"key":"inv-42","server":"billing","tool":"send_payment","args":{"amount":50}}'
curl -s localhost:8787/v1/calls/complete -d '{"key":"inv-42","status":"succeeded","result":{"id":"p-1"}}'
```

The API has no authentication. Bind it to loopback or put it behind something that authenticates.

## MCP stdio proxy

```
effectward proxy --policy policy.yaml --server-name billing --audit audit.jsonl --state state.jsonl \
  --call-timeout 30s --listen 127.0.0.1:8787 -- npx some-mcp-server
```

The proxy sits between an MCP client and a stdio MCP server and enforces the policy on every `tools/call`. Everything else passes through untouched.

- Denied and approval-pending calls never reach the server. The client gets a tool result with `isError: true` and the reason.
- Clients opt into idempotency by sending `_meta["effectward/idempotencyKey"]` in `tools/call`. Calls without it are policy-checked and audited only, except `require_approval` calls, which get a key derived from the tool and arguments.
- If the server does not answer within `--call-timeout`, the client gets an error saying the outcome is unknown and the call is marked unknown. A response that arrives later still resolves the record.
- `--listen` exposes the same approval API as sidecar mode so a human can approve from outside the stdio session.

## Koog adapter

`adapters/koog` is a separate Gradle project that wraps Koog tools so every execution goes through the sidecar. It depends on Koog 1.4.0 and does not modify it.

It is not published to Maven Central yet. Build it from source (`cd adapters/koog && gradle build`) and depend on the resulting jar or include the sources in your project.

```kotlin
val registry = ToolRegistry { tool(SendPayment()) }
    .guarded(EffectwardClient("http://127.0.0.1:8787"), KotlinxSerializer(), server = "billing")
```

- `GuardedTool` extends `ToolBase` and delegates everything to the wrapped tool, so descriptors and serialization are unchanged.
- The default key is a hash of tool name and arguments. Use `Keys.fromMetadata("toolCallId")` or your own `KeyStrategy` for per-call keys.
- `allow` runs the tool and reports the outcome. `replay` returns the recorded result without running the tool. Everything else throws `EffectwardBlockedException`.
- If the sidecar is unreachable the call fails closed with `EffectwardUnavailableException`.

```
cd adapters/koog && gradle runExample
```

## Audit log

One JSON object per line: `ts`, `event` (`decision`, `dispatch`, `complete`, `unknown`, `approve`, `deny`, `resolve`, `replay`, `repeat`, `conflict`), `key`, `server`, `tool`, `effect`, `rule`, `state`, `reason`, `actor`.

`replay` is written only when a recorded `succeeded` or `failed` outcome is returned. A repeated begin for a key that is pending approval, in flight, unknown or denied is logged as `repeat`.

## FAQ

### How do I require human approval for an agent tool call?

Add a rule with `effect: require_approval` to the policy. The call is held as `pending_approval` until someone calls `POST /v1/calls/{key}/approve` or `/deny`. `require_approval` needs a key, so a keyless call that would need approval is denied.

```yaml
- name: large-payments-need-a-human
  tool: send_payment
  when:
    - {arg: amount, op: gt, value: 100}
  effect: require_approval
```

### How do I stop an AI agent from running the same payment or email twice?

Send an idempotency key with each side-effecting call. When the same key and request come back, effectward returns the recorded `succeeded` or `failed` outcome (`replay`) and nothing is executed twice. The same key with a different request returns `conflict`.

### Is there a Go library or sidecar for policy checks on MCP tool calls?

Yes. `effectward proxy` sits between an MCP client and a stdio MCP server and enforces the policy on every `tools/call`. Denied and approval-pending calls never reach the server. It is not an MCP gateway, a scanner or a prompt guardrail.

### Can I use effectward with Koog in Kotlin?

There is a Koog adapter in `adapters/koog`: `.guarded(EffectwardClient("http://127.0.0.1:8787"), KotlinxSerializer(), server = "billing")` wraps a `ToolRegistry` so every execution goes through the sidecar. It is not published to Maven Central yet, so build it from source.

### What happens if a tool call times out or the response is lost?

The call is marked `unknown` and any retry with that key returns `approval_required` until a human or script approves, denies or resolves it. A late `complete` for an unknown call is accepted and resolves it.

### Does effectward use a model to decide what is allowed?

No. The policy is deterministic YAML evaluated top to bottom, first match wins, and `default` applies if nothing matches (`deny` when omitted). Every decision and outcome is written to an append-only JSONL audit log.

## Licence

Apache-2.0. See `LICENSE`.
