# Run the AuthRail sidecar with Docker Compose

Run sidecar 0.4.0 from Docker Hub or GHCR with mounted deployment credentials. The API must support the [deployment connection protocol](../PROTOCOL.md#deployment-connection).

The sidecar runs beside the protected application. AuthRail supplies signed Rails
and retains reports. Prepare a named deployment in Agents, select published Rails,
choose Observe or Enforce, create its deployment token and register the application's
public signing key. The application keeps its private signing key and provider
credentials. Obtain the API address from your administrator.

## 1. Pull the release and get the Compose file

With Docker Engine or Docker Desktop running, pull the release and select it for Compose.

```sh
export AUTHRAIL_SIDECAR_IMAGE=authrail/authrail-sidecar:0.4.0
docker pull "$AUTHRAIL_SIDECAR_IMAGE"
docker run --rm "$AUTHRAIL_SIDECAR_IMAGE" --version
git clone --branch v0.4.0 --depth 1 https://github.com/AuthRail/authrail-sidecar.git
cd authrail-sidecar
```

For GHCR, set the image to `ghcr.io/authrail/authrail-sidecar:0.4.0`. Run the remaining commands from the checkout containing `docker/compose.yaml`.

## 2. Prepare your AuthRail settings and private files

The sidecar needs the deployment token and the public key registered for the
application. The token determines the organisation and deployment; there are no
separate identity values to enter. On first startup, the sidecar verifies your
configured API's HTTPS connection and retains its signing trust privately.
The application keeps its private key and business-provider credentials.

Preserve any existing state and credentials when changing deployment tooling.
This Compose project must not replace a previous sidecar's storage with a blank
volume while requests or reports remain unresolved.

Your operator prepares three private files outside the checkout: the deployment
token, a separate random adapter token of at least 32 characters, and the
application’s public PEM key. Use absolute paths so Compose mounts the intended
files. The application’s private key stays with the application.

The sidecar user, UID 10001, must be able to read its mounted files. On Linux,
use ownership `10001:10001`, mode `0400` and a protected parent directory.
Compose mounts file secrets but does not repair host ownership. Docker Desktop
can map permissions differently; check readability without printing secrets.
Keep access limited to the required user rather than making files world-readable,
and keep credentials out of build arguments and image layers.

Set these shell variables to the paths and non-secret setup values. Replace
all placeholders; the API origin comes from your AuthRail administrator:

```sh
export AUTHRAIL_CONTROL_PLANE_URL=https://api.authrail.io
export AUTHRAIL_DEPLOYMENT_TOKEN_PATH=/private/runtime/deployment-token
export AUTHRAIL_ADAPTER_TOKEN_PATH=/private/runtime/adapter-token
export AUTHRAIL_EXECUTOR_PUBLIC_KEY_PATH=/private/runtime/executor-public.pem
```

## 3. Start the container and check readiness

With the release image pulled and the settings above exported in the same terminal:

```sh
docker compose -p authrail-runtime -f docker/compose.yaml up -d --no-build
docker compose -p authrail-runtime -f docker/compose.yaml ps
docker compose -p authrail-runtime -f docker/compose.yaml exec sidecar /usr/local/bin/authrail-container health
```

`up -d` starts the selected image in the background and creates the named state
volume on first use. The last command produces no output and exits 0 when a
valid signed bundle is loaded. If it exits 1 or Compose reports `unhealthy`,
check the API address, selected Rails, credential files and signing-key pin.
Inspect startup messages with:

```sh
docker compose -p authrail-runtime -f docker/compose.yaml logs --tail 50 sidecar
```

A healthy sidecar has loaded valid signed rules. Enforce also needs AuthRail to acknowledge the required execution records. Check [health and reporting](../OPERATIONS.md#check-health-and-recording) if the container is running but a protected call cannot proceed.

## 4. Connect your protected application

The sidecar deliberately binds **loopback only**, including in Docker. Publishing
7078 or addressing `http://sidecar:7078` cannot make a separate container work.
Add your protected application service to this Compose project with:

```yaml
services:
  executor:
    image: your-protected-application:reviewed-version
    network_mode: service:sidecar
    depends_on:
      sidecar:
        condition: service_healthy
```

Your application image should include the Node.js, Go or Python SDK around
the function that performs the work. Configure it to use `http://127.0.0.1:7078`
and mount its adapter token, private signing key and provider credentials where
the application expects them. Only that application container needs the private
key and provider credentials. Follow the SDK guide for caller authentication,
request checks, provider idempotency and result handling.

Both containers share a network namespace, not a filesystem. They cannot use the
same listening ports. Publish only your application's necessary ingress ports
on the **sidecar** service, whose namespace owns them; never publish 7078. When
the sidecar container is recreated, recreate the executor too so it joins the
new namespace. Do not place the untrusted agent in this namespace: it must not
reach the sidecar directly or read executor secrets. SDK wrapping and namespace
placement alone do not prove all provider/credential bypass paths are closed.

For a host application, use the [native installation](https://docs.authrail.io/docs/native).

## Restart, offline recovery and upgrades

The named volume stores the **entire** `/var/lib/authrail` directory, including
`state.json`, connection binding, rollback sequence floor, lock, observation queue, trajectory ledger
and recording-gap archives. The same volume and credentials must accompany a
restart. File secrets remain in their protected host locations, mounted read-only.
Never use `docker compose down -v`, anonymous replacement volumes, a blank state
file, or a copied older state snapshot as a recovery technique.

On a fresh named volume, Docker copies the image's directory ownership and mode
0700 for UID 10001. An existing bind mount must be provisioned by its owner with
equivalent private ownership; the image never runs a root permission-repair step.
Use one state volume per instance and keep the Compose project name stable.
Changing the project name creates a different volume and therefore a fresh
instance; it is not an upgrade.

Before an upgrade, quiesce protected requests and stop this executor/sidecar
pair under your change procedure. Back up the entire stopped volume with its
private permissions and host secret files. Build/pin a reviewed compatible
image, recreate the pair against the same volume, then check health, exact
bundle sequence, public-key fingerprints, queued reports and SDK conformance
before routing calls. Rollback replaces the binary image and retains the latest
state, never an older queue or lower sequence. If that binary cannot read the
state, leave Enforce stopped and resolve compatibility rather than resetting it.

During an outage, reports can remain queued on disk. Enforce still waits for
AuthRail to save permission and the execution-start report, even if the sidecar
has cached rules. Observe continues running the function. After service returns,
inspect pending and blocked reports and investigate any recording gaps.

If a completion report was lost, the application needs to check the provider
and reconcile the outcome before considering another attempt. Restarting the
sidecar resumes report delivery, not the business operation; the provider’s
record remains the place to establish its effect independently.
