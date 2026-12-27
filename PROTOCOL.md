# Local Runtime adapter protocol, format 1

The local sidecar is bound to one deployment. A protected application calls it
on loopback with a separate adapter Bearer token. The deployment credential
stays in the sidecar; provider and signing credentials stay in the protected
application. The application authenticates its caller, resolves the resource,
and reviews every path by which the agent could reach the provider. An
unprotected equivalent path is bypass exposure, regardless of a healthy
sidecar or a passing conformance test.

## Deployment connection

At first startup, the sidecar sends its deployment Bearer credential to
`GET /runtime/deployment/connection` at the operator-configured HTTPS API origin.
The authenticated response contains `deployment.organisationId`,
`deployment.deploymentId` and `trustedSigningKeys` with SHA-256 SPKI fingerprints.
The sidecar bounds and validates the complete response and refuses redirects.
It never derives signing trust from a downloaded Rail bundle.

The private connection file binds the API origin, resolved identity and trusted
pins to that instance's retained state. It stores a credential digest, never the
token. An unchanged credential can restart with the cached binding; a replacement
requires live authentication to the same deployment. Signing pins remain unchanged
unless the operator explicitly supplies reviewed pins. A normal configuration sync
still checks current credential authority, signed bundle audience, sequence,
activation and expiry. Cached identity never grants execution permission by itself.

## Call and result checks

`POST /evaluate` requires `Authorization: Bearer <adapter token>`, a stable
business `Idempotency-Key`, `Content-Type: application/json`, and this JSON
shape:

```json
{
  "formatVersion": 1,
  "requestId": "00000000-0000-4000-8000-000000000001",
  "operationVersionId": "00000000-0000-4000-8000-000000000002",
  "phase": "tool_call",
  "arguments": { "invoiceId": "invoice_123" },
  "attribution": {
    "principalId": "staff_123",
    "sessionId": "task_123",
    "resourceId": "invoice_123",
    "principalSource": "application_session",
    "resourceSource": "application_lookup"
  },
  "identityProof": {
    "issuedAt": 0,
    "expiresAt": 0,
    "signature": "base64url Ed25519 signature from the protected application"
  }
}
```

Current SDK/sidecar source also accepts optional `expectedBundle` with `bundleId`
and positive `sequence`, taken from the preparation plans. A changed verified
selection returns HTTP409 `{"code":"configuration_changed"}` before retaining a
decision/report. The SDK may prepare again once from original input. It must not
retry a business callback, execution start, arbitrary failure or uncertain effect.
This expectation is denial-only and is excluded from the signed canonical input.
Older published sidecars may reject this new field; use matching updated releases
when published and never silently drop the fence to obtain a decision.

The displayed times and signature are placeholders for the field shape, not a
usable request. The live proof has a short validity window. The signed
statement is `authrail.observe.executor.v1` and binds organisation and
deployment, request ID, stable action key, exact Operation Version, phase,
SHA-256 of the canonical input, attribution, optional human review summary
digest, and issue/expiry times. The canonical input is a JSON object in this
order: `arguments`, optional `result` for `tool_result`, optional
`factResolutions`, optional `trajectory`. Object keys within arguments and
values are sorted by UTF-8 bytes, matching Go `encoding/json`. Use the Node or
Go SDK source and the signed proof tests as executable examples. A customer
adapter must reproduce those bytes exactly; an imported OpenAPI operation or
agent-supplied argument is not a reviewed executor contract.

Numeric evaluation uses finite binary64 values and their canonical JSON decimal
representation. Exact incoming number literals must preserve their numeric value
through that representation; a value such as `9007199254740993` must be rejected,
not checked as a rounded neighbour while the protected callback receives the
original integer. The Go SDK rejects lossy literals before signing; the sidecar
rejects raw lossy arguments/results before evaluation. Python rejects integers outside its safe JSON integer range; Node
numbers already use binary64. Use reviewed string fields for exact identifiers
or quantities outside that numeric contract. This does not add arbitrary-precision
evaluation or change the callback's arguments silently.

For `tool_result`, reuse the same request ID, action key, exact Operation,
attribution, facts, and trajectory; add a bounded JSON object `result` and
sign a new phase proof. Arguments and result are each limited to 64 KiB.
The complete evaluation request is limited to 512 KiB so both objects can fit
alongside bounded facts, Guard evidence, contextual findings and identity proof.
SDK prepared context and sidecar responses retain their 128 KiB limits; the
larger request envelope does not expand any individual value's limit.
A call decision never proves that the tool ran. In
Observe, both decisions are advisory. In Enforce, the adapter may invoke its
protected executor only after a fresh covered `allow` with
`recordingStatus: retained` and `reportReplayed: false`. Missing, queued,
uncovered, unavailable, replayed, denied, or mismatched responses stop that
path. The result must be checked before exposing it. A result denial can
withhold output but cannot reverse an earlier external effect.

An `approval_required` decision is a durable wait, not permission to run. A
named human reviews the bound call; the protected executor then sends a fresh
signed `POST /approval-permits/claim`. A successful one-use permit binds the
same Action and input. An uncertain claim cannot be retried blindly. The
Policy may return `approval_required` again for the result because it evaluates
the same business arguments. An adapter may release that retained result only
with a previously claimed permit for the same Action; a denied, missing,
replayed, or different-Action result still blocks exposure.
signed `POST /approval-permits/recover` reads only an existing unexpired permit
for the same Action, input, and executor before any start receipt. It never
issues a second permit. An unavailable read cannot authorize a callback. The
protected executor sends signed `POST /execution-receipts` events for
`started`, `succeeded`, or `unknown`, with `Idempotency-Key` equal to
`<Action ID>:<attempt ID>:<event>`. The attempt ID is the checked call request
ID. The provider idempotency key is `ar-<Action ID>` and remains stable across
attempts. The sidecar forwards signed executor assertions; it never executes
the business operation or verifies the provider result. For an uncertain
outcome, the executor checks the provider by the original key and reports
`reconciled_succeeded` or `reconciled_failed` with a provider reference. Only
an authenticated no-effect reconciliation can permit a fresh attempt.

The optional W3C `traceparent` header is validated and forwarded with checks,
claims, receipts, and queued Observe reports. It is correlation only. Do not
put sensitive payloads in trace fields or use them as identity or proof.

## Managed trajectory sessions

The adapter-authenticated local listener provides these source APIs:

- `POST /trajectory/sessions`, with `principalId` and `sessionId`, admits or
  inspects one active session. It returns those identities, a sidecar-issued
  `generation` and `nextSequence`. Repeating admission for the active identity
  returns its current generation; callers never choose an issued generation.
- `POST /trajectory/sessions/retire`, with those identities and the exact
  `generation`, returns204. A repeated retirement cannot close a replacement
  generation using the same session name. Retirement ends trajectory history,
  not pending execution, approvals, evidence delivery or uncertain effects.
- `POST /trajectory/sessions/migrate-legacy`, with `disableLegacy: true`, is an
  explicit compatibility change. It returns `legacyDisabled: true` and
  `retiredLegacySessions`. It disables legacy admission and removes legacy
  trajectory histories atomically; managed admission never invokes it implicitly.

Managed snapshots include positive JavaScript-safe integer `generation` and
`sequence`, in canonical order after `sessionId` and before optional `start`.
The same sequence and frozen snapshot accompany the call and its result. They
are included in the signed input digest. Admission's next sequence is not a
reservation: concurrent calls using it cannot both claim different inputs.
Re-admit to inspect the durable next sequence after interruption. Completed
hooks compact into ordered verified reads and the latest exact result replay
checkpoint; older compacted hooks cannot become new calls. Session retirement
retains a monotonic issuance watermark instead of an ever-growing tombstone set.
Legacy snapshots remain compatible until explicit migration. Never clear private
journals to reset a generation or recover an unknown effect. These APIs require
matching source SDK/sidecar releases; published older artifacts do not supply them.

## Action-level conditions

A condition of exactly `{"kind":"always"}` matches without reading request or
result fields. It expresses a Policy decision for the exact Operation Version
bound to that Rail. Other condition properties are invalid. It does not broaden
signed bundle authority, bypass permissions, or override denial or approval
rules. SDKs continue to transport signed rules to the sidecar for evaluation.

## Built-in credential protection

`matches_credentials_v1` compares a reviewed string field with the literal
profile `credential_formats_v1`. Field operands and other profiles are rejected.
Missing or non-string values remain unresolved. The profile recognises PEM
private-key opening markers (`PRIVATE KEY`, `RSA PRIVATE KEY`, `EC PRIVATE KEY`,
`OPENSSH PRIVATE KEY`), `gh[pousr]_` plus 36 ASCII letters/digits,
`github_pat_` plus 82 ASCII letters/digits/underscores, and `AKIA`/`ASIA` plus
16 uppercase ASCII letters/digits. Token matches require non-token boundaries
on both sides; ASCII letters, digits and underscore are token characters.
Encoded, split and other credential formats are outside this profile.

The built-in sanitize handler is `authrail_redact_credentials_v1`, version
`cea4d8ac57cc39a33a9584742b56e412ff889026cb6b69b086bccbe4cc25d833`.
It replaces the entire reviewed string with `[REDACTED]` when the profile matches
and preserves it otherwise. Maintained SDKs resolve this implementation without
custom registration and reject attempts to replace its reserved identity.
The sidecar also rejects evidence that leaves a recognised credential in that
output, even when its digest matches. The version identifies the reviewed
implementation contract; evidence does not attest the customer's executable.

Before relaying a contextual reading, the sidecar checks selected material against
standalone credential-denial rules and built-in redaction targets for the exact
field and applicable phase. Protected credential material is withheld locally,
including in Observe. A result-time reading that reuses request fields retains
their call-time protections. This does not change Observe's business execution
semantics or turn contextual interpretation into permission.

The original `approved_destination_v1` template uses ordinary exact string
comparisons. The web-specific `approved_web_destination_v1` template uses the
HTTPS comparison described below. Neither performs network isolation, DNS
verification or redirect checks.
The protected application must execute against the checked destination.

## Guard processing requirements

Guard format 3 may attach `obligations` to a condition rule. Each obligation
contains `kind` (`sanitize`, `transform`, or `isolate`), `handlerId`, an exact
64-character lowercase SHA-256 `handlerVersion`, and `target` with `root`
(`arguments` at tool call or `result` at tool result) and a reviewed field
`path`. Processing is required for that phase regardless of whether the
condition later matches. Conditions are evaluated against the processed value.
Sanitization and transformation target string fields. They cannot change the
Operation's resource identity. Isolation is a required protected boundary,
not a Boolean supplied by an agent; adapters without a supported isolation
handler must stop.

`GET /guard-requirements?operationVersionId=<UUID>&phase=tool_call|tool_result`
uses the local adapter Bearer token. It returns `formatVersion: 1`, the exact
Operation and phase, `bundleId`, `sequence`, `coverage`, and `requirements`.
Each requirement includes its `railVersionId`, `ruleId`, and the obligation
fields above. This read does not authorize a call, update trajectory, create
an Action, or retain a Decision Certificate. Unavailable or uncovered lookup
cannot authorize processing or execution. The final evaluation rechecks the
current signed bundle; a stale plan cannot fulfil a new requirement.

The protected adapter runs only an application-registered handler whose ID,
version and kind match. It passes that handler a copy of the target string,
changes only that exact field, and computes SHA-256 over the canonical JSON
string before and after processing. It sends optional `guardEvidence` in the
signed evaluation input, after `trajectory`: an ordered array of
`{phase,bundleId,kind,handlerId,handlerVersion,target,inputSha256,outputSha256}`.
Object keys inside this array use canonical JSON ordering. The evidence is
part of the signed input digest. Only call-phase evidence enters the stable
effect digest, so checking a result does not change the effect identity. Result checks keep call-phase evidence as well as their own.
The sidecar checks the exact bundle, handler, phase, field, and output digest
before applying the conditions. Different handlers for overlapping targets
conflict; identical requirements are fulfilled once. Evidence never grants
business permission or overrides a deny, missing fact, or approval.

`evaluation.obligations` records the exact requirements with `status` set to
`fulfilled`, `missing`, or `conflict`, and bounded before/after digests when
fulfilled. Missing or conflicting requirements cannot return allow or a
claimable approval. Observe remains advisory and does not transform the
customer's tool inputs or results. Application signatures identify the
executor's assertions; they do not independently verify handler code, content
classification, or sandbox containment. Unsupported isolation remains blocked
until a concrete supported adapter establishes its protected boundary.

## Conformance and coverage

`conformance/v1` is the source fixture corpus mirrored in the Node and Go SDK
repositories. Both SDK test suites execute decision, canonical input, and
failure cases. A deterministic Go SDK proof is also verified by the real
sidecar handler. Source and mirrors must be byte-identical when changed.
Existing sidecar handler tests cover request authentication,
signature verification, report retention, approval forwarding, and receipt
forwarding. A customer-built adapter should run the same cases plus exact
canonicalization, malformed input, timeout, retry, and result-hook tests
against its own host. Passing these fixtures proves translation behavior,
not complete interception. Inventory the agent's tool calls, tool results,
subagents, local files, shell, network egress, provider credentials, and
unknown tools; disclose uncovered or bypass paths in the deployment review.

## Execution outcomes in Observe

Observe does not authorize execution, but the protected executor can report
what actually happened. This uses the existing execution receipt lifecycle,
with no permit and no blocking start step. Only the executor may classify
`succeeded`, `failed`, `unknown`, `reconciled_succeeded`, or `reconciled_failed`.
A tool exception alone does not prove no effect happened.

`POST /execution/observed-receipts` uses the adapter Bearer token and
`Idempotency-Key: operationVersionId:actionKey:attemptId:event`. Its exact body
is `{operationVersionId,actionKey,attemptId,event,inputSha256,
providerIdempotencyKey,providerReference,keySha256,proof}`. IDs, references, and
digests use the existing protocol bounds. The input digest is the original
canonical tool-call input, including its facts and trajectory. `attemptId` is
the original prepared call request ID; it must not be regenerated for reporting.
No raw input or result is sent.

The Ed25519 statement has this exact key order:
`{type,organisationId,deploymentId,operationVersionId,actionKey,attemptId,event,
inputSha256,providerIdempotencyKey,providerReference,keySha256,issuedAt,expiresAt}`
with `type: authrail.execution.receipt.observe.v1`. Proof spans at most 30
seconds. Delayed, signed outcome evidence remains historical evidence after
that window; it never grants permission. Final intake requires the current
registered executor key to match the independently verified original Observe
call and its exact input and attempt. Observe completion can accompany an
advisory deny without changing that decision.

The sidecar verifies and durably queues evidence in its existing private report
state, sharing the 512-entry and 40 MiB bounds with decision reports. Decision
reports flush before outcomes; unavailable matching calls remain queued.
`202 {recordingStatus: queued}` means local persistence only.
`201 {recordingStatus: retained,receiptId,actionId,state,replayed}` means central
retention. Report delivery failure must never rerun the business operation.
Unresolved effects remain unknown until explicit provider reconciliation.

Central receipt retention stores the exact signed statement, signature, and
public-key snapshot. Older receipts without that retained assertion must remain
identifiable as older evidence; never synthesize a signature for them.

## Unified Rail bundles

Bundle format 2 adds a `checkId` to each unified check binding. The
`railId` and `versionId` still identify the Rail and its published version.
The same check can apply to several Action versions. A Policy fact binding
uses `dataCheckId` to select a Data check from the same Rail version and
Action. Formats 1 and 2 use the existing signed configuration envelope.
Retained format 1 bundles still use the original binding shape.

Format 2 emits each selected Rail version once in `railVersionIds`.
For a unified check, `matchedRuleIds` uses `<checkId>:<ruleId>`.
Contextual requests and signed findings include `checkId` for unified
checks, as do Guard requirements and their recorded statuses. Existing
format 1 reports and signatures keep their original field layout.

## Hosted evaluator (current source)

The separate `authrail-hosted-sidecar` command serves HTTP over a private Unix
socket. The API supplies trusted configuration and executor keys. The SDK and
self-hosted Sidecar use the local adapter protocol. Both evaluators select Data
requirements from the signed bundle.

Read Data requirements for an exact Action version and phase.
`POST /data-requirements`

The hosted envelope includes organisationId, deploymentId, bundleId, sequence,
configurationSha256, operationVersionId, phase and trustedPins. On a cache miss,
resend the exact envelope with its configuration. The response echoes the
configuration binding and returns the plan. Each requirement pins the source
version and reviewed contract. The runtime reads the sources and submits the
facts as part of normal evaluation.

Evaluate an exact request using the existing Go Rail engine.
`POST /evaluate`

The API envelope contains organisationId, deploymentId, bundleId, sequence,
configurationSha256, actionKey, the existing signed EvaluationRequest as request,
and optional requestJSON containing the exact original HTTP JSON bytes. The API
forwards those bytes so an earlier JavaScript parse cannot round signed numbers.
The envelope also includes
executorPublicKeys (base64url Ed25519) and trustedPins (SPKI SHA-256). An optional
configuration string contains exact JSON configuration bytes matching its digest.
A cache miss returns 409 with code CONFIGURATION_REQUIRED. The API may resend that
same request once with its configuration. Responses echo the binding, requestId and
actionKey and include evaluation plus the existing metadata-only ObserveIntake as
report. Unavailable/uncovered configuration returns no retainable report. The API
owns the final authority check and durable retention; the sidecar never reports
back to the API or opens business journals in this mode.

Read bounded warm configuration identities for authoritative reconciliation.
`GET /cache/bindings`

Evict scoped configurations using an array of organisationId/deploymentId pairs.
`POST /cache/invalidate`

Check process liveness over the same private socket.
`GET /health/live`

The cache is replaceable, bounded and isolated by tenant/deployment/version/digest.
Each request supplies current signer/executor trust, even on a cache hit. Cache
invalidation does not grant permission. Complete client trajectories stay unverified;
rules needing complete history cannot pass without the future durable history owner.
Each replica needs its own socket/volume and configured API monitor. No socket or
file journal is shared as durable session/trajectory state.

### Current approval freshness and provider references

`POST /approval-permits/status` requires the existing signed exact Action/approval
identity. Its safe response includes `state`, `expiresAt` and mandatory boolean
`requiresRefresh`. States include `permit_issued` for a provably unused permission
and `superseded` for a retained earlier review. Waiting does not expire a pending
request; expiry describes supporting freshness. Status never claims permission.

Execution receipts carry an optional opaque provider reference of at most4000 UTF-8
bytes with no controls or surrounding whitespace. A start has no provider reference;
reconciliation requires one. Provider idempotency keys keep their existing128-character
restricted contract. Receipt envelopes are bounded32KiB to accommodate escaped
reference bytes. References are evidence, never endpoints or new execution authority.

For complete read history across renewal, only central Enforce retention may link
the current result bundle to the original call bundle. Each remains recorded under
its actual version with the retained result certificate. No equivalent-authority
claim is inferred from labels or local IDs; Observe and unavailable retention fail
closed. This never extends the original call/fact/permit expiry.

### Web destination comparison

`matches_destination_v1` compares a reviewed string with a canonical HTTPS
hostname and optional path literal, such as `https://example.com/policies`.
An explicit `*.` prefix allows the base hostname and its subdomains. Paths
match on segment boundaries. Queries do not affect the match. Only ASCII DNS
hostnames (including punycode) are supported. IP addresses, credentials,
non-default ports, fragments, encoded paths, backslashes and dot segments are
rejected. Missing and non-string values remain unresolved. Invalid saved
policies are rejected. Negate the match to deny unapproved destinations.
Executors must use the checked URL and reject unchecked redirects. Matching
does not perform DNS verification or provide network isolation. This comparison
requires a sidecar build that implements `matches_destination_v1`; older builds
reject the unsupported condition.

## Targeted redaction and shared Guard versions

The reserved `authrail_redact_text_v2_1` through `authrail_redact_text_v2_7`
processors replace detected sensitive spans with `[REDACTED]`, preserving other
text. Their immutable versions pin the selected combination of credential, email
and payment-card formats. A recognised unterminated private-key block is removed
through the end of the selected text. Combinations use one processor per exact
field, rather than overlapping independent processing claims. Old v1 whole-field
handlers and withholding retain their original behaviour. The sidecar validates
reserved versions and rejects evidence whose output retains a selected format.

A bundle can repeat one Guard Rail/version identity for distinct reviewed action
versions. Every entry retains its own operation contract and content. Runtime
selects entries by the exact requested operation version; one action cannot use
another action's content selection, assessment or processing requirements.
Customer selection and renewal deduplicate the parent Guard version identity.
