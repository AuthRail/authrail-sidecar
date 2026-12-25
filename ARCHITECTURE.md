# Sidecar Architecture

The sidecar is the customer-side Runtime decision process for one AuthRail
deployment. It verifies the deployment's signed Rails and evaluates checks
sent by a local adapter. It does not execute the customer's tool or hold the
tool's provider credentials.

```text
AuthRail ── signed deployment bundle ──▶ sidecar ◀── signed call/result ── application
   ▲                                      │                                  │
   └──── bounded reports and health ─────┘                                  └── protected tool
```

## Ownership and trust

The operator configures the API origin and supplies the deployment token through
the process environment or a mounted secret. The sidecar resolves organisation and
deployment identity through the authenticated HTTPS connection endpoint. It accepts
neither redirects nor a Rail bundle's self-declared key as initial signing trust.

A private connection record binds that API origin, identity and trusted pins to
the runtime state. It retains only a credential digest, never the token. Unchanged
credentials can restart offline with the saved binding; replacement credentials
require live authentication to that same deployment. Existing signing trust changes
only when the operator supplies reviewed fingerprints explicitly. Invalid state or
a conflicting identity stops startup instead of resetting it.

The application provisions its own Ed25519 private signing key and registers only
the public key in Configure. The private key and provider credentials stay with the
application. The sidecar receives the public key and a separate local adapter token.
Current/previous application keys retain bounded overlap and queue acknowledgement
rules. The operator updates mounted secrets under the owning credential/key
lifecycle; restarting does not issue credentials, revoke consent or replay effects.

The private state directory uses mode 0700 and files mode 0600. Atomic writes fsync
the replacement file before rename and sync the parent directory. The process lock
fences concurrent owners of that complete state set. Docker mounts the entire state
directory on a persistent volume; native process managers retain the same private
path across restarts and version changes.

| Owner | Responsibility |
| --- | --- |
| Protected application | Authenticate the caller, resolve the target, read trusted context, keep provider credentials, and execute the function. |
| Local adapter | Bind the reviewed Operation Version and stable action key to call/result hooks; sign the application's claims. |
| Sidecar | Authenticate the adapter, verify the application signature and active Rails, evaluate locally, queue bounded decision reports, and forward signed execution receipts. |
| AuthRail server | Authenticate the deployment, retain accepted Action/certificate/Activity records, and expose customer history. |

The application key proves that the application asserted principal, session,
resource, and context references. It does **not** independently prove the
person, resource, provider read, execution, or that every action passed through
the adapter. A signed execution receipt establishes what the registered
application reported, while the provider's record remains external. A bypass
path remains advisory. Predecision responses in both
modes report `enforced: false` because the sidecar cannot verify that the
adapter applied them. Neither sidecar health nor a decision is execution proof.
The sidecar reports both the full decision input digest and the canonical
business arguments digest. The latter stays fixed across a reconciled no-effect
retry while facts and trajectory are evaluated afresh; each execution receipt
still binds its own full call digest.

## Parallel Rail evaluation

The Sidecar validates Data facts and runs independent Guard and Policy checks
in a bounded pool. Policies with fact bindings run once their facts are
available. Result Guards run with the Action result. The evaluator combines
outcomes and evidence in bundle order so completion order does not change
the decision.

The hosted runtime requests Data requirements over the private Sidecar
socket. The hosted and self-hosted evaluators use the same Action- and
phase-specific bundle selection logic. The hosted response binds the
verified deployment, bundle sequence and configuration digest. The caller
reads the sources and returns facts for local evaluation.

## Contextual fallback

Policy Contextual AI uses the signed business instructions and exact reviewed text
fields of an approval-enabled Action. The deterministic evaluator runs first for
each Policy Rail. Its allow, deny or approval decision remains authoritative;
only an indeterminate Rail without missing deterministic data is eligible for AI.
An allow from another Rail cannot satisfy that unresolved Rail. A deterministic
deny or approval avoids further interpretation.

Adapters submit the normal signed evaluation envelope to authenticated
`POST /contextual-requirements`. The sidecar verifies executor identity, exact
bundle selection and trajectory before returning a v2 plan containing only
eligible Rail IDs, phase and fields. It does not disclose the business instructions
or retain a decision at this stage. Guard disclosure restrictions still apply to
selected material. The final evaluation retains the ordinary reporting owner.

A v2 reading proof binds organisation, deployment, bundle, Rail, Action version,
request, phase, input, attribution, selected-material digest and executor key.
AuthRail signs a bounded finding with an outcome instead of a typed assessment
answer. The evaluator verifies that same scope and freshness. Trusted uncertainty
requires approval; absent, invalid or unavailable findings remain closed. No AI
finding can override a deterministic decision or fill missing ordinary data.

Immutable published v1 assessment Rails retain their typed reader and original
semantics. The legacy GET plan is confined to those contracts; new fallback
requests and findings contain no assessment identity or answer schema.

## Bundle synchronization

The sidecar authenticates one deployment to AuthRail and downloads its active
Rail bundle. Before use, it verifies the configured signing-key fingerprint,
signature, organisation and deployment IDs, activation time, expiry, and
sequence. A newer removal clears the active bundle. An older sequence cannot
replace a newer one after restart.

The latest accepted sequence lives in a private state file. An invalid file
stops startup rather than resetting rollback protection. If AuthRail becomes
unreachable, a previously verified bundle may remain usable only
until its expiry. A missing or invalid bundle makes coverage unavailable,
not allowed.

`/health` exposes configuration and queue status without exposing the bundle
or deployment credential. A bounded authenticated health signal also reaches
AuthRail. Neither signal establishes that every tool was intercepted.
When configured, the sidecar exports redacted OTLP/HTTP traces and metrics to
a customer-operated OpenTelemetry Collector. Export uses a bounded memory
queue and short deadline; a missing or failing Collector never changes a
decision, receipt, or report. `/health` includes a process-local cumulative
`telemetryFailures` count for dropped spans and failed exports. That count is
not evidence of central ingestion or interception coverage.

## Local check

The adapter calls loopback `/evaluate` with a separate adapter Bearer token,
a stable `Idempotency-Key`, the exact Operation Version, phase, request ID,
bounded action fields, and an application-signed assertion. The assertion
binds the deployment, action key, phase, canonical input digest, and principal,
session, and optional resource references. The sidecar verifies the configured
Ed25519 public key and short validity window before evaluation or reporting.

The application must resolve a required resource from the reviewed Operation
argument. A missing, different, or untrusted identity leaves coverage
unavailable and produces no covered central certificate. Only signed
principal and resource IDs are available to local Rail conditions; other
attributes must come from reviewed, trusted context.

The active Data Rails project bounded values from exact reviewed source
versions. Account, lookup, record key, type, and freshness must match. A Data
Rail supplies context; it never authorizes the business action. Guard Rails
may deny or clear their boundary. Policy Rails may allow, deny, or require
approval. Missing trusted facts or incomplete context remain unresolved.
An unselected Operation is uncovered. The sidecar does not invoke a provider
or model to invent missing context.

## Guard processing

Guard format 3 fixes phase-wide processing before condition evaluation. The
side-effect-free authenticated `/guard-requirements` read lets protected adapters
resolve registered handlers against the current bundle. Exact handler versions,
reviewed string targets, current bundle, and output digests must match signed
evidence. Resource identity cannot be transformed. Conflicting requirements or
missing evidence stay unresolved; unsupported isolation remains blocked.
Call-phase evidence remains in result checks and stable effect identity; result
proofs affect the signed input without changing that identity. No raw input or
output is added to retained reports. See `PROTOCOL.md` for canonical ordering and
bounds. The executor signature asserts processing, not independent code proof.

## Session context

For a prior-read Guard, the application may sign an ordered snapshot of
successful read Operation Versions from the same authenticated session. The
sidecar keeps a private, restart-safe ledger of matching signed call and
successful result hooks. It checks the snapshot against that ledger and the
active bundle's result-hook coverage. Cross-session, duplicate, changed,
missing, or incomplete history cannot clear a Guard. An exact earlier read
may deny even when a Policy would allow.

The private ledger bounds active sessions, outstanding hooks and distinct read
Operation Versions. Managed sessions use sidecar-issued monotonic generations
and signed hook sequences. Completed reads compact into ordered verified history
and a bounded replay checkpoint. Retiring an exact generation atomically removes
its full history while retaining the issuance watermark, so it cannot reopen.
Reports and uncertain business effects keep their separate durable owners.
Legacy histories remain readable. An explicit authenticated migration disables
new legacy admissions and retires their rows together; ordinary managed admission
does not change legacy compatibility. A full or lost ledger makes the decision
unavailable; clearing files does not recover authority. Version2 journals fail
closed on older binaries and must be preserved when changing matched releases. Small typed session values are usable only when listed in
the reviewed Operation. Tool results do not establish prior business effects;
those need authenticated execution receipts.

For AI-assisted Data facts, the protected application supplies one typed
resolution and bounded extraction provenance from a reviewed source. The
sidecar checks source, account, model settings, instructions version, document
digest and location, size, time, type, and uncertainty. It does not call the
model or treat its answer as an authorization decision. Raw documents and
fact values stay local.

## Reporting and recovery

For a covered call or result, the sidecar sends the outcome, exact bundle and
rule references, fact status and bounded provenance, canonical input digest,
and signed application assertion to AuthRail. It never uploads raw tool
arguments, results, fact values, or lookup keys. The server verifies the
registered application key and retains an idempotent Action and a certificate
marked as deployment-reported, not independently verified as enforced or
executed. The Node and Go Enforce adapters require retained call and result
reports before proceeding at each phase.

Before upload, the sidecar writes metadata to a private queue beside its
state file. It retries after restart and while running. The queue holds at
most 512 reports and has a 40 MiB file bound. A failed upload remains `queued`;
a failed or full queue is `unavailable`. Recording failure never blocks an Observe
function. Each sidecar instance owns its own queue. Retry selects eligible reports
in bounded batches and durably rotates attempted entries before delivery, so
blocked or repeatedly rejected reports cannot starve later evidence.

During application-key rotation, the configured new and previous public keys
may verify assertions within the bounded overlap. The server can permanently
reject a report signed by a closed key. Such a report stays in the queue as
`blocked`, not silently certified or retried forever. A separate operator
token protects local gap inspection and acknowledgement. The operator reviews
blocked metadata against independent application records and writes a reason;
the sidecar durably records that acknowledgement before removing the queue
entry. A full or inaccessible review history leaves the report blocked.
Acknowledgement does not create a central Action or certificate.

Keep the state file and its report queue, gap history, and trajectory ledger
together on private storage through restart and rollback. Never share a state
path between instances or reset these files as a recovery shortcut.

## Reading an approval before resuming work

The authenticated local `POST /approval-permits/status` route forwards a fresh
`authrail.approval.status.v1` executor proof using the deployment credential.
It returns only matching Action/approval IDs, durable review state, freshness and
expiry. Pending requests remain visible after their supporting facts expire.
`permit_issued` identifies an unused permission; `superseded` preserves old review
history. Missing freshness is unavailable, never assumed fresh. Status polling
never votes, issues a permit or consumes an approval. Its signature purpose
is distinct from a claim. The protected application still uses the ordinary SDK
claim/recovery and retained-start flow before calling a business function.

## Prepared configuration changes

Local evaluation accepts an optional `expectedBundle` containing the bundle ID
and sequence used for Guard, Data and contextual preparation. A different selected
verified bundle returns HTTP409 with `configuration_changed` before decision/report
retention. This is a denial-only condition; it grants no authority and does not
change signed business input. A customer SDK may prepare again once from original
input and refresh facts. It never repeats execution start or a business operation.
The evaluator checks the selected bundle again to cover concurrent synchronization;
ordinary failure, denial and ambiguous transport errors do not permit this retry.

A read result crossing a bundle renewal keeps its actual result bundle and the
original call bundle separately in the private trajectory ledger. A central
retained Enforce result certificate is required for that link: the API checks
original call freshness, same attempt and current authority generation. Local
bundle IDs alone cannot establish equivalence. Failed/ambiguous retention leaves
a history gap and withholds the result. Observe keeps exact bundle continuity.

## Data availability decisions

A selected Data Rail can declare an unavailable outcome independently of Policy
conditions. Legacy content without that setting keeps its prior behaviour. The
explicit block option preserves missing-data evidence and stops execution. The
approval option requires the reviewed Action's approval capability and applies only
to unavailable or stale source answers. Untrusted identity, account, record or value
cannot become an approval exception. A trusted read supplies a fact; it grants no
business permission and cannot override a Policy or Guard denial. The signed report
retains unresolved source evidence even when an exact availability exception asks
for human approval.
