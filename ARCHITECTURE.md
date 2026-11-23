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

The executable's `setup` connection step opens this installation's browser sign-in
page and accepts a proof-bound callback on an ephemeral IPv4 loopback listener.
The person confirms one deployment. Its temporary setup bearer remains in memory
and is accepted only by the server's dedicated setup routes. Redirects are refused;
remote API/sign-in addresses require HTTPS. No provider key or browser cookie is
transferred to the terminal.

The terminal creates/reuses an Ed25519 private key and submits only the public PEM.
Its private directory uses mode 0700 and files mode 0600. A saved connection binds
that directory to one API origin, organisation and deployment; a different binding,
unsafe file or different registered key stops setup without overwriting files.
`connection.json` holds non-secret IDs, signing pins and the public-key fingerprint.
It contains no setup bearer or deployment credential. This connection step does
not start a sidecar or establish that an application function has been protected.

Native operational options are retained separately in versioned private metadata.
The installer validates supported options, copies optional operator credentials and
previous public keys into immutable private files, and atomically replaces only
the configuration references during an explicit update. The current public key
remains bound to the retained application key. A foreground restart loads these
options without changing deployment credentials, Runtime state or queued work;
unknown options and native/Docker ownership mismatches stop configuration.

Explicit credential replacement uses a separate purpose-bound browser grant.
The terminal saves one private versioned candidate journal before confirmation;
the grant pins the predecessor ID/generation, candidate ID/digest and retained
executor fingerprint. Initial setup cannot rotate credentials. An interrupted
replacement resumes only the same candidate after fresh confirmation, including
an already-committed candidate whose acknowledgement was lost. Legacy generation
metadata can be filled once from the exact predecessor; known authority never
rebases. Local credential promotion is atomic and never restores an older token.
An installation lock fences setup/configuration and foreground runs. Docker
replacement additionally verifies ownership, exact container/image and volumes,
confirms stop, updates only its private deployment-token mount through a stopped
helper, verifies the resulting file, then restarts that same container if needed.
Native promotion uses a short existing Runtime file lease while stopped; no
Runtime journal lease is held across browser or API calls. Committed replacement,
local installation failure and restart failure remain separate recovery facts.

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
