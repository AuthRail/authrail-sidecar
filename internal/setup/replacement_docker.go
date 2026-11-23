package setup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
)

func (d *dockerInstallation) replacementContainer(ctx context.Context) (*dockerContainer, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	retained, err := d.receipt()
	if err != nil || !retained {
		return nil, errors.New("restore the Docker installation receipt before credential replacement")
	}
	for _, name := range []string{d.stateVolume, d.credentialsVolume} {
		if err := d.ownedVolume(ctx, name, false); err != nil {
			return nil, err
		}
	}
	container, err := d.inspect(ctx)
	if err != nil {
		return nil, err
	}
	if container == nil {
		return nil, errors.New("restore this owned container with installation start before replacing its credential; retained volumes were not changed")
	}
	return container, nil
}

func (d *dockerInstallation) stopReplacement(ctx context.Context, id string) error {
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	current, err := d.replacementContainer(ctx)
	if err != nil || current.ID != id {
		return errors.New("the owned Docker container changed; credential replacement was not dispatched")
	}
	if current.State.Running {
		if _, err := d.command(ctx, nil, "stop", "--time", "15", id); err != nil {
			return errors.New("Docker stop could not be confirmed; no credential was promoted")
		}
	}
	current, err = d.replacementContainer(ctx)
	if err != nil || current.ID != id || current.State.Running {
		return errors.New("Docker is not verified stopped; no credential was promoted")
	}
	return nil
}

var errReplacementTokenMissing = errors.New("the stopped credential file is missing")

func (d *dockerInstallation) replacementToken(ctx context.Context, id string) (string, error) {
	data, err := d.command(ctx, nil, "cp", id+":/run/secrets/.", "-")
	if err != nil {
		return "", err
	}
	reader := tar.NewReader(bytes.NewReader(data))
	var result string
	found := false
	seen := map[string]bool{}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", errors.New("cannot inspect the stopped credential file")
		}
		if header.Typeflag == tar.TypeDir {
			continue
		}
		name := strings.TrimPrefix(header.Name, "./")
		if seen[name] || (name != "deployment-token" && name != "adapter-token" && name != "executor-public.pem") || header.Typeflag != tar.TypeReg || header.Mode != 0400 || header.Uid != 10001 || header.Gid != 10001 || header.Size < 0 || header.Size > 8192 {
			return "", errors.New("the stopped credential file is not an owned private regular file")
		}
		seen[name] = true
		if name != "deployment-token" {
			continue
		}
		value, err := io.ReadAll(io.LimitReader(reader, 8193))
		if err != nil || len(value) > 8192 {
			return "", errors.New("stopped credential file exceeds its bound")
		}
		result = strings.TrimRight(string(value), "\r\n")
		found = true
	}
	if !found {
		if seen["adapter-token"] && seen["executor-public.pem"] {
			return "", errReplacementTokenMissing
		}
		return "", errors.New("the stopped credential mount is incomplete")
	}
	return result, nil
}

func (d *dockerInstallation) validateReplacementToken(ctx context.Context, id string, journal credentialReplacement, candidate string, partial bool) error {
	token, err := d.replacementToken(ctx, id)
	if err != nil {
		if partial && errors.Is(err, errReplacementTokenMissing) {
			return nil
		}
		return err
	}
	digest := credentialDigest(token)
	if digest == journal.PredecessorSHA256 || digest == journal.Intent.CandidateSHA256 {
		return nil
	}
	if partial && strings.HasPrefix(candidate, token) {
		return nil
	}
	return errors.New("Docker credential differs from the exact retained predecessor and candidate; existing files were not replaced")
}

func (d *dockerInstallation) installReplacement(ctx context.Context, journal credentialReplacement, token string) error {
	ctx, cancel := context.WithTimeout(ctx, 90*time.Second)
	defer cancel()
	container, err := d.replacementContainer(ctx)
	if err != nil || container.ID != journal.DockerContainerID || container.State.Running {
		return errors.New("the owned Docker container is not verified stopped")
	}
	if err := d.validateReplacementToken(ctx, container.ID, journal, token, true); err != nil {
		return err
	}
	helper, err := d.command(ctx, nil, "create", "--network", "none", "--label", installationLabel+"="+d.owner, "--mount", "type=volume,src="+d.credentialsVolume+",dst=/run/secrets", publishedImage)
	if err != nil {
		return err
	}
	id := strings.TrimSpace(string(helper))
	if len(id) != 64 {
		return errors.New("invalid stopped credential helper identity")
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = d.command(cleanup, nil, "rm", id)
	}()
	data, err := d.command(ctx, nil, "inspect", "--type", "container", id)
	var values []dockerContainer
	if err != nil || json.Unmarshal(data, &values) != nil || len(values) != 1 {
		return errors.New("cannot verify the stopped credential helper")
	}
	owned := values[0]
	if owned.ID != id || owned.State.Running || owned.Config.Image != publishedImage || owned.Config.Labels[installationLabel] != d.owner || owned.HostConfig.NetworkMode != "none" || len(owned.HostConfig.PortBindings) != 0 || len(owned.Mounts) != 1 || owned.Mounts[0].Type != "volume" || owned.Mounts[0].Name != d.credentialsVolume || owned.Mounts[0].Destination != "/run/secrets" || !owned.Mounts[0].RW {
		return errors.New("the credential helper does not own the expected stopped secret mount")
	}
	// Only this file is copied, while the verified Runtime is stopped. A crash can
	// leave a partial secret file, so the retained candidate must be replayed and
	// verified before any restart; Runtime storage is never restored or rewritten.
	var archive bytes.Buffer
	writer := tar.NewWriter(&archive)
	content := []byte(token + "\n")
	if err := writer.WriteHeader(&tar.Header{Name: "deployment-token", Mode: 0400, Uid: 10001, Gid: 10001, Size: int64(len(content))}); err != nil {
		return err
	}
	if _, err := writer.Write(content); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	current, err := d.replacementContainer(ctx)
	if err != nil || current.ID != container.ID || current.State.Running {
		return errors.New("Runtime started or ownership changed before the secret update")
	}
	if _, err := d.command(ctx, &archive, "cp", "-a", "-", id+":/run/secrets"); err != nil {
		return err
	}
	installed, err := d.replacementToken(ctx, container.ID)
	if err != nil || installed != token {
		return errors.New("Docker credential installation could not be verified; Runtime remains stopped")
	}
	current, err = d.replacementContainer(ctx)
	if err != nil || current.ID != container.ID || current.State.Running {
		return errors.New("Runtime ownership changed during credential installation")
	}
	if journal.RestartDocker {
		if _, err := d.command(ctx, nil, "start", container.ID); err != nil {
			return errors.New("the new credential is installed but Docker restart failed")
		}
		current, err = d.replacementContainer(ctx)
		if err != nil || current.ID != container.ID || !current.State.Running {
			return errors.New("Docker restart could not be confirmed")
		}
	}
	return nil
}
