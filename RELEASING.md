# Releasing

This guide is for maintainers. Public setup remains in the README. `VERSION` owns
the distribution version. Update it in the release commit before pushing `main`.
Preparing another release does not publish it.

## Check a candidate

A push to `main` runs CI once, including native distributions and container
integration checks. Pull requests do not start CI. After that exact commit passes,
run the **Release** workflow from `main`, using its `VERSION` and **publish
unchecked**:

```sh
gh workflow run release.yml --ref main -f version=0.2.0 -F publish=false
```

CI retains the verified distributions for 14 days. Release requires a successful
`main` push CI run for the exact source commit and downloads its artifacts. It
checks their checksums and version/revision identity without rerunning CI or
rebuilding. A failed, pending or missing CI run cannot supply a release. Expired
artifacts require rerunning all jobs in the original push CI, not rebuilding in
Release. Artifact names include the CI attempt; a release cannot mix artifacts
from different attempts.
These artifacts are temporary review downloads, not public releases.

## Before publishing

Complete the connected release checks, confirm the exact main commit and tested
sidecar/SDK combination, and obtain the owner's release approval. Create only
that approved version tag; never move a published tag. The publish workflow
requires the tag to point to the exact main commit being run. An intervening
main commit requires reviewing the release identity again.

Keep the GitHub publishing environment restricted to `main`. It has no required
reviewer or waiting period. An explicit Release workflow run with **publish
checked** publishes the artifacts from the successful push CI run. A pull request,
ordinary push or check-only run cannot publish.

## Sidecar distribution

Use the GitHub environment **release**. The workflow publishes the same CI
images to GHCR and Docker Hub. Create a public Docker Hub repository named
`authrail-sidecar` in the company namespace. Set environment variables
`DOCKERHUB_NAMESPACE` and `DOCKERHUB_USERNAME`, and the environment secret
`DOCKERHUB_TOKEN` to a token that can push to that repository. GHCR uses the
workflow's GitHub token. After publishing, the workflow anonymously pulls both
Docker Hub platforms, compares their image IDs to the saved CI artifacts and
runs the AMD64 binary's version check before creating the GitHub release.

Push CI builds native archives for Linux/macOS, amd64/arm64, and Docker
images for Linux amd64/arm64. Native runtime/restart tests run on the CI host
platforms; the additional native targets are cross-compiled. Both container
architectures run the container checks, with arm64 emulation on the hosted runner.
Each binary reports its version/revision through `--version`.

The publish job downloads and verifies the checked artifacts, pushes the saved
images with versioned architecture tags, assembles the versioned multi-platform
image, then creates a GitHub release containing native archives and checksums.
It does not rebuild the images while holding registry credentials or overwrite
an existing version. A partial publication requires review before retrying.

The 0.1.0 images have been uploaded to GHCR but remain **private** because the
organisation disables public package visibility. The owner must allow public
packages and change this package to **Public** before anonymous pulls can work.
Do not advertise the image as publicly available until that change is verified.
For each public release, verify anonymous pulls. Use the published image digest for deployment. Check
native archive checksums and binary/manifest identity, install from an empty
setup, and verify the exact SDK/package combination before updating public docs.
The check-only image archives are review artifacts, not published registry images.
