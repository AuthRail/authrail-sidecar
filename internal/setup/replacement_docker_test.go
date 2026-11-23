package setup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

type replacementDockerFixture struct {
	d                                                           *dockerInstallation
	token                                                       string
	running, badOwner, stopFailure, copyFailure, restartFailure bool
	duplicateMount                                              bool
	writes, starts                                              int
}

func newReplacementDockerFixture(t *testing.T) *replacementDockerFixture {
	t.Helper()
	directory := t.TempDir()
	if err := os.Chmod(directory, 0700); err != nil {
		t.Fatal(err)
	}
	d, err := dockerFor(directory, "https://api.example.test", connection{OrganisationID: "org", DeploymentID: "deployment", TrustedPins: []string{"pin"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := d.retainReceipt(); err != nil {
		t.Fatal(err)
	}
	f := &replacementDockerFixture{d: d, token: "original", running: true}
	d.commandRunner = f.command
	return f
}

func (f *replacementDockerFixture) container(helper bool) dockerContainer {
	var c dockerContainer
	c.ID = strings.Repeat("a", 64)
	c.Config.Image, c.Config.User, c.Config.Env = publishedImage, "10001:10001", f.d.environment()
	c.Config.Entrypoint = []string{"/usr/local/bin/authrail-container"}
	c.Config.Labels = map[string]string{installationLabel: f.d.owner}
	if f.badOwner {
		c.Config.Labels[installationLabel] = "different"
	}
	c.HostConfig.ReadonlyRootfs = true
	c.HostConfig.NetworkMode = "bridge"
	c.HostConfig.CapDrop = []string{"ALL"}
	c.HostConfig.SecurityOpt = []string{"no-new-privileges:true"}
	c.State.Running = f.running
	addMount := func(name, destination string, rw bool) {
		c.Mounts = append(c.Mounts, struct {
			Type, Name, Destination string
			RW                      bool
		}{"volume", name, destination, rw})
	}
	if helper {
		c.ID, c.State.Running, c.HostConfig.NetworkMode = strings.Repeat("b", 64), false, "none"
		addMount(f.d.credentialsVolume, "/run/secrets", true)
	} else {
		addMount(f.d.stateVolume, "/var/lib/authrail", true)
		addMount(f.d.credentialsVolume, "/run/secrets", false)
		if f.duplicateMount {
			c.Mounts[1] = c.Mounts[0]
		}
	}
	return c
}

func (f *replacementDockerFixture) command(_ context.Context, input io.Reader, args ...string) ([]byte, error) {
	encode := func(v any) ([]byte, error) { return json.Marshal(v) }
	switch args[0] {
	case "volume":
		if args[1] == "ls" {
			return []byte(strings.TrimSuffix(strings.TrimPrefix(args[len(args)-1], "name=^"), "$")), nil
		}
		return encode([]any{map[string]any{"Name": args[2], "Labels": map[string]string{installationLabel: f.d.owner}}})
	case "ps":
		return []byte(strings.Repeat("a", 64)), nil
	case "inspect":
		return encode([]dockerContainer{f.container(args[len(args)-1] == strings.Repeat("b", 64))})
	case "create":
		if input != nil || args[len(args)-1] != publishedImage {
			return nil, errors.New("unexpected helper")
		}
		return []byte(strings.Repeat("b", 64)), nil
	case "stop":
		if f.stopFailure {
			return nil, errors.New("stop unknown")
		}
		f.running = false
		return nil, nil
	case "start":
		f.starts++
		if f.restartFailure {
			return nil, errors.New("restart failed")
		}
		f.running = true
		return nil, nil
	case "rm":
		return nil, nil
	case "cp":
		if input == nil {
			var output bytes.Buffer
			w := tar.NewWriter(&output)
			for _, entry := range []struct{ name, value string }{{"deployment-token", f.token}, {"adapter-token", "retained-adapter"}, {"executor-public.pem", "retained-key"}} {
				if err := w.WriteHeader(&tar.Header{Name: entry.name, Mode: 0400, Uid: 10001, Gid: 10001, Size: int64(len(entry.value))}); err != nil {
					return nil, err
				}
				if _, err := w.Write([]byte(entry.value)); err != nil {
					return nil, err
				}
			}
			if err := w.Close(); err != nil {
				return nil, err
			}
			return output.Bytes(), nil
		}
		if f.running {
			return nil, errors.New("attempted live write")
		}
		r := tar.NewReader(input)
		h, err := r.Next()
		if err != nil {
			return nil, err
		}
		if h.Name != "deployment-token" || h.Mode != 0400 || h.Uid != 10001 || h.Gid != 10001 {
			return nil, errors.New("unexpected credential archive")
		}
		value, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		if _, err := r.Next(); err != io.EOF {
			return nil, errors.New("extra file in credential update")
		}
		f.writes++
		f.token = strings.TrimSpace(string(value))
		if f.copyFailure {
			f.token = f.token[:8]
			return nil, errors.New("interrupted copy")
		}
		return nil, nil
	}
	return nil, errors.New("unexpected Docker operation")
}

func TestReplacementDockerRefusesLiveUnownedOrUnconfirmedStop(t *testing.T) {
	f := newReplacementDockerFixture(t)
	j := credentialReplacement{DockerContainerID: strings.Repeat("a", 64), PredecessorSHA256: credentialDigest(f.token)}
	if err := f.d.installReplacement(context.Background(), j, "candidate-token"); err == nil || f.writes != 0 {
		t.Fatal("live Runtime accepted a write")
	}
	f.stopFailure = true
	if err := f.d.stopReplacement(context.Background(), j.DockerContainerID); err == nil || f.writes != 0 || !f.running {
		t.Fatal("uncertain stop accepted")
	}
	f.badOwner = true
	if _, err := f.d.replacementContainer(context.Background()); err == nil || f.writes != 0 {
		t.Fatal("unowned container accepted")
	}
	f.badOwner, f.duplicateMount = false, true
	if _, err := f.d.replacementContainer(context.Background()); err == nil || f.writes != 0 {
		t.Fatal("duplicate mount hid a missing credential mount")
	}
}

func TestReplacementDockerRepairsExactCandidateAndRetainsCommittedRestartFailure(t *testing.T) {
	f := newReplacementDockerFixture(t)
	candidate := "candidate-token-kept-private"
	j := credentialReplacement{DockerContainerID: strings.Repeat("a", 64), RestartDocker: true, PredecessorSHA256: credentialDigest(f.token), Intent: replacementIntent{CandidateSHA256: credentialDigest(candidate)}}
	if err := f.d.stopReplacement(context.Background(), j.DockerContainerID); err != nil {
		t.Fatal(err)
	}
	f.copyFailure = true
	if err := f.d.installReplacement(context.Background(), j, candidate); err == nil || f.running || f.starts != 0 {
		t.Fatal("partial copy restarted Runtime")
	}
	f.copyFailure, f.restartFailure = false, true
	if err := f.d.installReplacement(context.Background(), j, candidate); err == nil || !strings.Contains(err.Error(), "new credential is installed") || f.token != candidate || f.running {
		t.Fatal("committed credential/restart failure was not retained", err)
	}
	f.restartFailure = false
	if err := f.d.installReplacement(context.Background(), j, candidate); err != nil {
		t.Fatal(err)
	}
	if !f.running || f.token != candidate || f.writes != 3 {
		t.Fatal("same candidate was not recovered")
	}
}
