package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

func (d *dockerInstallation) createArguments(name, image, transition string) []string {
	args := []string{"create", "--name", name, "--label", installationLabel + "=" + d.owner, "--network", "bridge", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--restart", "unless-stopped", "--stop-timeout", "15", "--mount", "type=volume,src=" + d.stateVolume + ",dst=/var/lib/authrail", "--mount", "type=volume,src=" + d.credentialsVolume + ",dst=/run/secrets,readonly"}
	if transition != "" {
		args = append(args, "--label", "io.authrail.setup.transition="+transition)
	}
	for _, value := range d.environment() {
		args = append(args, "--env", value)
	}
	return append(args, image)
}
func (d *dockerInstallation) verifyArtifact(ctx context.Context, artifact dockerArtifact, allowPull bool, output io.Writer) error {
	if _, err := d.command(ctx, nil, "image", "inspect", artifact.Image); err != nil {
		if !allowPull {
			return errors.New("the exact approved image is not locally available; existing installation was retained")
		}
		fmt.Fprintln(output, "Downloading the pinned approved AuthRail image…")
		if _, err := d.command(ctx, nil, "pull", artifact.Image); err != nil {
			return err
		}
	}
	data, err := d.command(ctx, nil, "run", "--rm", "--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges:true", "--entrypoint", "/usr/local/bin/authrail-sidecar", artifact.Image, "--version")
	var build struct {
		Version, Revision                              string
		BundleFormat, LocalProtocolFormat, StateFormat int
	}
	if err != nil || json.Unmarshal(data, &build) != nil || build.Version != artifact.Version || build.Revision != artifact.Revision || build.BundleFormat != 1 || build.LocalProtocolFormat != 1 || build.StateFormat != artifact.Writes.State {
		return errors.New("the pinned image does not match its approved build and protocol contract")
	}
	return nil
}
