<p align="center">
  <img src="assets/authrail-logo.png" alt="AuthRail" width="120" />
</p>

# AuthRail Sidecar

AuthRail helps organisations understand, govern and control what their AI systems do.
Gain visibility into AI operations, define rules using organisational policies,
control which actions AI systems can take, and require human approval for sensitive
decisions.

The sidecar runs beside your application and evaluates its deployment’s published rules, called **Rails**. For example, before an agent sends a payment, the application’s SDK asks the sidecar to check the request. In **Observe**, the application continues and records the decision. In **Enforce**, a denial stops the payment and a request that needs approval waits for review. The application holds the payment credential and sends the money. The SDK checks the result before returning it to the agent.

For a local rule check, the SDK sends the function arguments and result to the sidecar over loopback. AuthRail receives a decision record with identifiers and digests. When the application reports an outcome, the sidecar forwards its signed receipt, which can include a provider reference. Review summaries can also disclose fields the application supplies. Enabling Contextual AI or invoking a hosted model sends content for that separate request.

The sidecar polls AuthRail for signed rules every five seconds by default. Between updates it uses its verified local copy. If a refresh fails, the cached rules retain their original expiry. An Enforce operation that needs an upstream acknowledgement still depends on that acknowledgement.

## Install sidecar 0.4.2

**Docker.** Pull the Linux image and check its version. Docker selects the amd64 or arm64 build for your machine.

```sh
docker pull authrail/authrail-sidecar:0.4.2
docker run --rm authrail/authrail-sidecar:0.4.2 --version
```

The same release is available as `ghcr.io/authrail/authrail-sidecar:0.4.2`. Use the [Compose guide](docker/README.md) to start the sidecar and check readiness.

**Native.** Download the [release archive](https://github.com/AuthRail/authrail-sidecar/releases/tag/v0.4.2) for your operating system and CPU, verify its checksum, extract it and run `./authrail-sidecar --version`.

## Connect an application

1. In **Agents → Developer setup → Configure**, choose the deployment, select its published Rails and choose Observe or Enforce.
2. Create the deployment token and register the application’s Ed25519 public key. Keep the private key in the application.
3. Configure the sidecar with the API origin (normally `https://api.authrail.io`), deployment token, application public key and a persistent state directory. Give the SDK and sidecar a separate local adapter token so they can communicate privately. [Configuration settings](OPERATIONS.md#configuration-reference)
4. Start the sidecar. It retrieves the deployment identity and signed rules from AuthRail. Once it is ready, connect the SDK over loopback. A containerised application shares its sidecar’s network namespace. [Health checks](OPERATIONS.md#check-health-and-recording)

Choose the [Go SDK](https://github.com/AuthRail/authrail-sdk-go), [Node.js SDK](https://github.com/AuthRail/authrail-sdk-node) or [Python SDK](https://github.com/AuthRail/authrail-sdk-python). The [version table](COMPATIBILITY.md) identifies which SDK and sidecar setup to use.

## Run multiple instances

On a VM, run the sidecar as a separate process alongside the application. In Kubernetes, put the application and sidecar containers in the same Pod and configure the SDK to use `http://127.0.0.1:7078`. Route your Service to the application port. Each replica keeps its own claim. [Two-replica Kubernetes example](https://docs.authrail.io/docs/kubernetes)

The customer sidecar is **stateful**. It saves the deployment binding, signed configuration, pending reports and local session history. Pair each application replica with a local sidecar and give each sidecar its own persistent volume. Only one running process can own a given state directory.

If one sidecar stops, its paired application loses that local decision path. Other healthy application–sidecar pairs can serve independent requests. Restart the affected sidecar with its original volume to recover its state. Sending an in-flight request to a different replica does not transfer local history or pending reports. For an interrupted payment, recover the original execution and reconcile any uncertain provider outcome before retrying.

[State and recovery](OPERATIONS.md#recover-recording-gaps) · [Docker volume setup](docker/README.md) · [Architecture](ARCHITECTURE.md)

## Work on the sidecar

Build the binary from source with Go and run the test suite:

```sh
go build -o authrail-sidecar ./cmd/authrail-sidecar
go test ./...
```

The server integration suite runs connected SDK journeys against a real
Sidecar and disposable PostgreSQL. The Go suite covers persistence and retry
of offline reports across a Sidecar restart.

[Operations](OPERATIONS.md) covers key rotation, logs, readiness and reporting gaps. [Protocol](PROTOCOL.md) describes SDK requests and the separate hosted evaluator used by the AuthRail API. [Contributing](CONTRIBUTING.md) and [Releasing](RELEASING.md) cover development and packaging.

## Unified Rails compatibility

Sidecar 0.4.2 reads both existing Rail bundles and unified Rail bundles. Use SDK 0.2.1 for unified Guard processing and Contextual AI.

## Local Git checks

Install Lefthook 2.2.4 and run `lefthook install` from this repository.
