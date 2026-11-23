package setup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
)

// Synthetic targets exist only in this command-boundary fixture. They are not
// published artifacts, usable installation inputs or production compatibility claims.
type transitionDockerFixture struct {
	d                                                                 *dockerInstallation
	containers                                                        map[string]dockerContainer
	state                                                             []byte
	stopFailure, createLostACK, startLostACK, badBuild, healthFailure bool
	foreignStateUser                                                  bool
	stops, starts, creates, writes                                    int
}

func newTransitionFixture(t *testing.T, newTrajectory int) *transitionDockerFixture {
	t.Helper()
	base := newReplacementDockerFixture(t)
	d := base.d
	old := approvedDockerArtifacts[0]
	to := dockerArtifact{Image: "fixture.invalid/runtime@sha256:" + strings.Repeat("2", 64), Version: "fixture-v2", Revision: "fixture-revision", Reads: dockerStateFormats{1, 1, 2, 1, 1}, Writes: dockerStateFormats{1, 1, newTrajectory, 1, 1}}
	d.artifacts = []dockerArtifact{old, to}
	d.targetImage = to.Image
	container := base.container(false)
	container.Name = "/" + d.container
	f := &transitionDockerFixture{d: d, containers: map[string]dockerContainer{container.ID: container}, state: transitionState(t, d.connection, 1, 12)}
	d.commandRunner = f.command
	return f
}
func transitionState(t *testing.T, value connection, trajectory int, floor int64) []byte {
	t.Helper()
	var data bytes.Buffer
	writer := tar.NewWriter(&data)
	files := map[string]any{"state.json": map[string]any{"formatVersion": 1, "organisationId": value.OrganisationID, "deploymentId": value.DeploymentID, "floor": floor, "trajectoryLedgerStarted": true}, "state.json.trajectory": map[string]any{"formatVersion": trajectory, "organisationId": value.OrganisationID, "deploymentId": value.DeploymentID, "sessions": []any{}}, "state.json.observations": map[string]any{"formatVersion": 1, "organisationId": value.OrganisationID, "deploymentId": value.DeploymentID, "entries": []any{}, "retainedUnknownEffects": "never restore or delete"}}
	for name, value := range files {
		content, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		if err := writer.WriteHeader(&tar.Header{Name: name, Mode: 0600, Uid: 10001, Gid: 10001, Size: int64(len(content))}); err != nil {
			t.Fatal(err)
		}
		if _, err := writer.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}
func (f *transitionDockerFixture) find(reference string) (dockerContainer, bool) {
	for _, value := range f.containers {
		if value.ID == reference || value.Name == "/"+reference {
			return value, true
		}
	}
	return dockerContainer{}, false
}
func (f *transitionDockerFixture) command(_ context.Context, input io.Reader, args ...string) ([]byte, error) {
	if input != nil {
		f.writes++
		return nil, errors.New("unexpected state or credential write")
	}
	encode := func(value any) ([]byte, error) { return json.Marshal(value) }
	switch args[0] {
	case "volume":
		if args[1] == "ls" {
			return []byte(strings.TrimSuffix(strings.TrimPrefix(args[len(args)-1], "name=^"), "$")), nil
		}
		return encode([]any{map[string]any{"Name": args[2], "Labels": map[string]string{installationLabel: f.d.owner}}})
	case "image":
		return nil, nil
	case "run":
		artifact, err := f.d.artifact(args[len(args)-2])
		if err != nil {
			return nil, err
		}
		revision := artifact.Revision
		if f.badBuild {
			revision = "wrong"
		}
		return encode(map[string]any{"version": artifact.Version, "revision": revision, "bundleFormat": 1, "localProtocolFormat": 1, "stateFormat": artifact.Writes.State})
	case "ps":
		if strings.HasPrefix(args[len(args)-1], "volume=") {
			if f.foreignStateUser {
				return []byte(strings.Repeat("f", 64)), nil
			}
			return nil, nil
		}
		name := strings.TrimSuffix(strings.TrimPrefix(args[len(args)-1], "name=^/"), "$")
		value, ok := f.find(name)
		if !ok {
			return nil, nil
		}
		return []byte(value.ID), nil
	case "inspect":
		value, ok := f.find(args[len(args)-1])
		if !ok {
			return nil, errors.New("missing container")
		}
		return encode([]dockerContainer{value})
	case "cp":
		return f.state, nil
	case "stop":
		f.stops++
		if f.stopFailure {
			return nil, errors.New("unknown stop")
		}
		value, ok := f.find(args[len(args)-1])
		if !ok {
			return nil, errors.New("missing")
		}
		value.State.Running = false
		f.containers[value.ID] = value
		return nil, nil
	case "rename":
		value, ok := f.find(args[1])
		if !ok {
			return nil, errors.New("missing")
		}
		if _, exists := f.find(args[2]); exists {
			return nil, errors.New("name collision")
		}
		value.Name = "/" + args[2]
		f.containers[value.ID] = value
		return nil, nil
	case "create":
		f.creates++
		old := f.containers[strings.Repeat("a", 64)]
		value := old
		value.ID = strings.Repeat("b", 64)
		value.State.Running = false
		value.Config.Image = args[len(args)-1]
		value.Config.Labels = map[string]string{installationLabel: f.d.owner}
		for index, arg := range args {
			if arg == "--name" {
				value.Name = "/" + args[index+1]
			}
			if arg == "--label" && strings.HasPrefix(args[index+1], transitionLabel+"=") {
				value.Config.Labels[transitionLabel] = strings.TrimPrefix(args[index+1], transitionLabel+"=")
			}
		}
		f.containers[value.ID] = value
		if f.createLostACK {
			f.createLostACK = false
			return nil, errors.New("create ACK lost")
		}
		return []byte(value.ID), nil
	case "start":
		f.starts++
		value, ok := f.find(args[1])
		if !ok {
			return nil, errors.New("missing")
		}
		value.State.Running = true
		f.containers[value.ID] = value
		if f.startLostACK {
			f.startLostACK = false
			return nil, errors.New("start ACK lost")
		}
		return nil, nil
	case "exec":
		if f.healthFailure {
			return nil, errors.New("rules unavailable")
		}
		return nil, nil
	}
	return nil, errors.New("unexpected Docker operation")
}
func TestDockerUpgradePreservesExactStateAndResumesLostCreateAndStart(t *testing.T) {
	f := newTransitionFixture(t, 1)
	before := append([]byte(nil), f.state...)
	ctx := context.Background()
	if err := f.d.changeVersion(ctx, "upgrade", false, io.Discard); err == nil || f.stops != 0 {
		t.Fatal("missing paused acknowledgement accepted")
	}
	f.createLostACK = true
	if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err == nil {
		t.Fatal("lost create was treated as success")
	}
	if err := checkReplacementStart(f.d.directory); err == nil {
		t.Fatal("ordinary restart bypassed transition")
	}
	f.startLostACK = true
	if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err == nil {
		t.Fatal("lost start was treated as success")
	}
	if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if f.creates != 1 || f.writes != 0 || !bytes.Equal(before, f.state) {
		t.Fatal("transition recreated a target or changed retained state")
	}
	journal, err := f.d.transition()
	if err != nil || journal.Phase != "complete" {
		t.Fatal("transition not retained", err)
	}
	old := f.containers[journal.FromID]
	target := f.containers[journal.ToID]
	if old.State.Running || old.Name != "/"+f.d.container+"-previous-"+journal.ID || !target.State.Running || target.Name != "/"+f.d.container {
		t.Fatal("owned container handoff failed")
	}
	receipt, err := f.d.readReceipt()
	if err != nil || receipt.Image != journal.ToImage || receipt.SequenceFloor != 12 {
		t.Fatal("receipt lost exact target or floor", err)
	}
	// Reports and sequence advances produced by the target belong to the latest
	// volume. Rollback must retain them, rather than restore the pre-upgrade bytes.
	f.state = transitionState(t, f.d.connection, 1, 19)
	latest := append([]byte(nil), f.state...)
	if err := f.d.changeVersion(ctx, "rollback", true, io.Discard); err != nil {
		t.Fatal(err)
	}
	if !f.containers[old.ID].State.Running || f.containers[target.ID].State.Running || !bytes.Equal(latest, f.state) || f.writes != 0 {
		t.Fatal("rollback did not retain latest state and exact predecessor")
	}
	receipt, err = f.d.readReceipt()
	if err != nil || receipt.SequenceFloor != 19 {
		t.Fatal("rollback lowered the accepted sequence floor", err)
	}
}
func TestDockerTransitionRefusesUnsupportedActualAndPossibleFutureState(t *testing.T) {
	for _, actual := range []bool{false, true} {
		t.Run(map[bool]string{false: "possible writes", true: "actual format"}[actual], func(t *testing.T) {
			f := newTransitionFixture(t, 2)
			ctx := context.Background()
			if actual {
				f.state = transitionState(t, f.d.connection, 3, 12)
				if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err == nil || f.creates != 0 {
					t.Fatal("unsupported actual state was accepted")
				}
				return
			}
			if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err != nil {
				t.Fatal(err)
			}
			stops := f.stops
			if err := f.d.changeVersion(ctx, "rollback", true, io.Discard); err == nil || f.stops != stops {
				t.Fatal("rollback ignored possibly written trajectory v2")
			}
			if f.writes != 0 {
				t.Fatal("state restore attempted")
			}
		})
	}
}
func TestDockerTransitionRefusesBuildMismatchStopUncertaintyAndCredentialOverlap(t *testing.T) {
	f := newTransitionFixture(t, 1)
	ctx := context.Background()
	f.badBuild = true
	if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err == nil || f.stops != 0 {
		t.Fatal("unverified build stopped old Runtime")
	}
	f.badBuild = false
	f.stopFailure = true
	if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err == nil || f.creates != 0 {
		t.Fatal("uncertain stop proceeded")
	}
	root, err := privateRoot(f.d.directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := saveReplacement(root, credentialReplacement{FormatVersion: 1, Phase: "staged"}); err != nil {
		t.Fatal(err)
	}
	if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err == nil {
		t.Fatal("pending credential candidate overlapped")
	}
}
func TestDockerCurrentPinIsNoopAndLegacyReceiptRemainsRecognized(t *testing.T) {
	f := newTransitionFixture(t, 1)
	f.d.targetImage = publishedImage
	root, err := privateRoot(f.d.directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	if err := replacePrivate(root, "docker-installation", []byte(f.d.owner+"\n"+publishedImage+"\n")); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := f.d.changeVersion(context.Background(), "upgrade", false, &output); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "No newer approved target") || f.stops != 0 || f.creates != 0 || f.writes != 0 {
		t.Fatal("current target silently upgraded")
	}
	if err := f.d.changeVersion(context.Background(), "rollback", true, io.Discard); err == nil {
		t.Fatal("rollback invented a predecessor")
	}
}

func TestDockerTransitionRefusesChangedExecutorStorageAndConcurrentStateOwner(t *testing.T) {
	for _, kind := range []string{"entrypoint", "state override", "running volume user", "sequence regression"} {
		t.Run(kind, func(t *testing.T) {
			f := newTransitionFixture(t, 1)
			ctx := context.Background()
			old := f.containers[strings.Repeat("a", 64)]
			switch kind {
			case "entrypoint":
				old.Config.Entrypoint = []string{"/unexpected"}
				f.containers[old.ID] = old
			case "state override":
				old.Config.Env = append(old.Config.Env, "AUTHRAIL_STATE_FILE=/different/state.json")
				f.containers[old.ID] = old
			case "running volume user":
				f.foreignStateUser = true
			case "sequence regression":
				receipt, err := f.d.readReceipt()
				if err != nil {
					t.Fatal(err)
				}
				receipt.SequenceFloor = 20
				if err := f.d.saveReceipt(*receipt); err != nil {
					t.Fatal(err)
				}
			}
			if err := f.d.changeVersion(ctx, "upgrade", true, io.Discard); err == nil || f.creates != 0 || f.writes != 0 {
				t.Fatal("unsafe transition was accepted")
			}
		})
	}
}
