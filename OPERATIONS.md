# Sidecar operations

Each running customer sidecar owns its state directory. See [running multiple instances](README.md#run-multiple-instances) before changing replica count or storage.

## Configuration reference

Your process manager supplies these settings. The Docker launcher also supports
`AUTHRAIL_DEPLOYMENT_TOKEN_FILE`, `AUTHRAIL_ADAPTER_TOKEN_FILE` and
`AUTHRAIL_OPERATOR_TOKEN_FILE` for mounted secrets; do not supply both a value and
its `_FILE` variant.

| Variable | Purpose |
| --- | --- |
| `AUTHRAIL_CONTROL_PLANE_URL` | AuthRail API address. |
| `AUTHRAIL_DEPLOYMENT_TOKEN` | Credential for the selected deployment. |
| `AUTHRAIL_TRUSTED_KEY_SHA256` | Optional independently verified signing fingerprints, comma-separated. Used to constrain initial trust or explicitly review a later rotation. |
| `AUTHRAIL_STATE_FILE` | Private persistent state-file path, unique per instance. |
| `AUTHRAIL_ADAPTER_TOKEN` | Separate local adapter token for `/evaluate`. |
| `AUTHRAIL_EXECUTOR_PUBLIC_KEY_FILE` | PEM public key of the protected application. |
| `AUTHRAIL_OPERATOR_TOKEN` | Optional separate token to enable local recording-gap review. |
| `AUTHRAIL_OTLP_ENDPOINT` | Optional OTLP/HTTP Collector base URL, for example `http://127.0.0.1:4318`. Use HTTPS for a remote Collector; omit it to disable export. |

`AUTHRAIL_PREVIOUS_EXECUTOR_PUBLIC_KEY_FILE` accepts the previous application
public key during a bounded rotation overlap. `AUTHRAIL_HEALTH_ADDR` changes
the loopback listener from `127.0.0.1:7078`; `AUTHRAIL_SYNC_INTERVAL` changes
the five-second Rail sync interval. Keep the listener on loopback.

The sidecar checks the signed bundle's organisation, deployment, sequence,
activation time, expiry, and signature before using it. An invalid private
state file stops startup rather than resetting rollback protection.

Before an upgrade, pause the protected application and stop the sidecar under
your change procedure. Preserve `AUTHRAIL_STATE_FILE` and its adjacent
`.connection.json`, `.observations`, recording-gap and trajectory files together. The new binary
should use the same deployment, trusted key fingerprints, adapter token and
public application key. Check `/health` for the expected configuration sequence,
valid rules, queue counts and key fingerprints before accepting requests again.

For rollback, replace the binary while keeping the latest state. An older
snapshot could erase queued reports or allow an earlier configuration sequence.
If the previous binary cannot read the current state, leave Enforce stopped
while resolving compatibility rather than creating a blank installation.
Package smoke checks exercise isolated restarts and sequence protection;
check the running application after carrying out its own upgrade.

## Connect your application

Place the SDK wrapper around the function that performs the work. It sends a
signed `tool_call` before the function and a `tool_result` after a successful
return, using the same business action key for both phases. The SDK handles
request formatting and signing for local `POST http://127.0.0.1:7078/evaluate`,
using the adapter token to authenticate the connection.

Your application authenticates the caller and finds the target record before
supplying those details to the SDK. The signature shows which application key
supplied them; it does not replace the application’s authentication or prove
that a provider operation succeeded. Required provider facts come from the
protected application’s readers, and Contextual AI uses the separate disclosure
flow described above. The sidecar evaluates this information rather than
performing the business operation itself.

## Follow local logs

Process logs help you diagnose the sidecar without setting up a monitoring
service. Native Runtime 0.2.0 and newer source write structured JSON events to
stderr. Your process manager controls native log collection. To follow a Docker
container’s process output:

```sh
docker logs --tail 50 --follow YOUR_SIDECAR_CONTAINER
```

The `decision` event shows the call or result phase, mode, outcome and recording
status. If required history could not be checked, `check_unavailable` identifies
that problem. `execution_report` describes what the application reported doing
and whether the report reached AuthRail. A later `report_delivered` means a
queued report arrived; resuming held work remains the application’s job.

`request_completed` records the SDK operation, HTTP status and elapsed time.
Use request, Action and attempt IDs to find related records, while treating an
HTTP success as a transport result rather than business permission. Logs omit
arguments, source text, credentials and provider response bodies.

Your operator chooses how to capture, rotate and keep these logs. Output is
best-effort: slow or failed logging can drop lines, counted by `logDrops` in
health. Durable Actions and report queues remain the record of the work.
Optional OTLP export sends traces and metrics to your Collector independently
of the process log.

The hosted evaluator can use the same Collector endpoint as the server. It
reports as `authrail-hosted-sidecar` by default. Set `OTEL_SERVICE_NAME` to
override the name and use `OTEL_RESOURCE_ATTRIBUTES` for deployment labels.
Keep credentials out of resource attributes. The Collector owns downstream
ingest credentials.

Use `authrail.sidecar.requests`, `authrail.sidecar.active` and
`authrail.sidecar.duration` (milliseconds) to compare evaluation and cache
routes. The hosted liveness probe is excluded. The configuration lookup
counter distinguishes hits, misses, supplied configurations and rejections.
`authrail.sidecar.decisions` separates phase, mode, outcome and coverage.
A successful evaluation request can still return a denial. Check
`authrail.sidecar.telemetry.failures` for local instrumentation failures,
dropped spans and failed exports.

## Check health and recording

Use `GET http://127.0.0.1:7078/health` to inspect loaded rules, application-key
fingerprints and queued or blocked reports. The `telemetryFailures` counter
tracks dropped spans and failed monitoring exports in this process; it does
not tell you whether a Collector stored the data. Monitoring failures leave
decisions running, and an invalid exporter configuration disables export.

The sidecar also sends a deployment health signal to AuthRail at startup and
every 30 seconds. These checks show the service’s condition. To establish
coverage, also run requests through the application and verify that the SDK
intercepts them.

For a covered check, `recordingStatus` distinguishes:

- `retained`: AuthRail saved the report and returned Action/certificate IDs.
- `queued`: the private sidecar queue saved it for retry; AuthRail has not
  retained it.
- `unavailable`: neither retention nor local queue durability is established.

If upload fails while local storage is working, the sidecar queues the report.
If the queue is full or unwritable, it records a reporting gap. Observe remains
advisory in either case. Enforce requires AuthRail to save permission and the
execution-start report before running a function, so a local queue alone
cannot authorise it. A result check may still stop output after an effect has
happened. Use the deployment’s health and logs alongside local `/health` when
investigating these states.

For human review, the SDK includes a signed `reviewSummary` with the few facts
a named reviewer needs. The sidecar verifies its signature and forwards the
summary instead of the full call arguments or result. Missing or invalid
review context leaves approval unavailable.

After approval, the SDK requests a short-lived permit through local
`POST /approval-permits/claim`. The sidecar forwards that request using its
private deployment credential, and the server consumes the approval once. If
the claim response is lost, `POST /approval-permits/recover` can retrieve the
same still-valid permit; it cannot issue another one or resume a started
attempt. The SDK provides these flows so application code does not need to
assemble the protocol.

Before invoking the provider, the SDK sends a signed `started` report through
`POST /execution-receipts` and waits for AuthRail to acknowledge that it saved
it. Completion and reconciliation reports use the same endpoint. A permit says
that the work may proceed; the application still performs the operation and
reports its outcome.

If that outcome becomes uncertain, use the original provider idempotency key
to investigate the provider’s record. Reconcile the Action only after establishing
success or no effect. A confirmed no-effect reconciliation can allow a fresh
decision and another attempt under the Action, using the same business arguments
and provider key. Facts and session history can be refreshed, and the new
decision may require another approval. The sidecar forwards the application’s
report; it does not independently verify the provider or retry the operation.

## Recover recording gaps

During application-key rotation, keep the old public key available only while
old reports drain. Check `pendingReports: 0` and `blockedReports: 0` on each
instance before retiring it. A revoked key cannot be used to certify queued
reports. An operator can inspect blocked-report metadata through the token-protected
`/observations/gaps` endpoint. After investigating a gap, they can acknowledge
it locally with a reason. This keeps the explanation without creating an
Action or certificate for a report AuthRail never received. Preserve the queue
and session ledger while investigating rather than clearing them to remove
a health warning.

## Resume a paused report

A failed decision upload remains in the sidecar’s private state directory. Each report gets five automatic retries, starting at about five seconds with exponential backoff and jitter. Another request can deliver while this one waits. Reports for the same action keep their dependency order.

If delivery still fails, restore connectivity and use the operator bearer token on the affected instance. `GET /reports/exhausted` lists the paused report IDs. Send one ID in a JSON body such as `{"id":"<report ID>"}` to `POST /reports/resume`. HTTP 204 means the worker can try that report again. Resuming reports never replays a provider call.
