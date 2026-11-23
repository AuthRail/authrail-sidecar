package setup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const transitionLabel = "io.authrail.setup.transition"

type dockerTransition struct {
	FormatVersion      int                `json:"formatVersion"`
	ID                 string             `json:"id"`
	Owner              string             `json:"owner"`
	Direction          string             `json:"direction"`
	Phase              string             `json:"phase"`
	FromImage          string             `json:"fromImage"`
	ToImage            string             `json:"toImage"`
	FromID             string             `json:"fromContainerId"`
	ToID               string             `json:"toContainerId,omitempty"`
	RetainedTargetName string             `json:"retainedTargetName,omitempty"`
	HighestWritten     dockerStateFormats `json:"highestWritten"`
	SequenceFloor      int64              `json:"sequenceFloor"`
}

func (d *dockerInstallation) transition() (*dockerTransition, error) {
	root, err := privateRoot(d.directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	data, err := readPrivate(root, "docker-transition.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var value dockerTransition
	if decodePrivateJSON(data, &value) != nil || value.FormatVersion != 1 || !identifier.MatchString(value.ID) || value.Owner != d.owner || (value.Direction != "upgrade" && value.Direction != "rollback") || !fingerprint.MatchString(value.FromID) || (value.ToID != "" && !fingerprint.MatchString(value.ToID)) || !value.HighestWritten.valid() || value.SequenceFloor < 0 {
		return nil, errors.New("the saved Docker transition is invalid; no installation was changed")
	}
	if _, err := d.artifact(value.FromImage); err != nil {
		return nil, err
	}
	if _, err := d.artifact(value.ToImage); err != nil {
		return nil, err
	}
	switch value.Phase {
	case "planned", "stopped", "renamed", "created", "promoted", "complete":
	default:
		return nil, errors.New("unsupported Docker transition phase")
	}
	if value.Direction == "rollback" && (!strings.HasPrefix(value.RetainedTargetName, d.container+"-previous-") || !identifier.MatchString(strings.TrimPrefix(value.RetainedTargetName, d.container+"-previous-"))) {
		return nil, errors.New("invalid retained predecessor name")
	}
	return &value, nil
}
func (d *dockerInstallation) saveTransition(value dockerTransition) error {
	root, err := privateRoot(d.directory)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return replacePrivate(root, "docker-transition.json", append(data, '\n'))
}
func (d *dockerInstallation) archiveTransition(value dockerTransition) error {
	root, err := privateRoot(d.directory)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	name := "docker-transition-" + value.ID + ".json"
	if err := createPrivate(root, name, append(data, '\n')); err != nil {
		before, readErr := readPrivate(root, name)
		if readErr != nil || strings.TrimSpace(string(before)) != string(data) {
			return err
		}
	}
	return nil
}
func checkDockerTransitionStart(directory string) error {
	root, err := privateRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := readPrivate(root, "docker-transition.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var value dockerTransition
	if decodePrivateJSON(data, &value) != nil || value.FormatVersion != 1 || value.Phase != "complete" {
		return errors.New("Docker version transition is incomplete; resume its installation upgrade or rollback command before other installation changes")
	}
	return nil
}
func requireCompletedReplacement(directory string) error {
	root, err := privateRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := readPrivate(root, "credential-replacement.json")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var value credentialReplacement
	if decodePrivateJSON(data, &value) != nil || value.FormatVersion != 1 || value.Phase != "complete" {
		return errors.New("finish the saved credential replacement before changing Docker versions")
	}
	return nil
}
func (d *dockerInstallation) containerNamed(ctx context.Context, name string, artifact dockerArtifact) (*dockerContainer, error) {
	list, err := d.command(ctx, nil, "ps", "-a", "--format", "{{.ID}}", "--filter", "name=^/"+name+"$")
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(string(list)) == "" {
		return nil, nil
	}
	return d.inspectReference(ctx, name, artifact)
}

// The installation lock is held by the CLI. No Runtime journal lease spans Docker calls.
func (d *dockerInstallation) changeVersion(ctx context.Context, direction string, paused bool, output io.Writer) error {
	if err := requireCompletedReplacement(d.directory); err != nil {
		return err
	}
	previous, err := d.transition()
	if err != nil {
		return err
	}
	if previous != nil && previous.Phase != "complete" {
		if previous.Direction != direction {
			return fmt.Errorf("resume installation %s for the saved transition; no new version was selected", previous.Direction)
		}
		if !paused {
			return errors.New("pause the protected application and acknowledge --application-paused before resuming")
		}
		return d.resumeTransition(ctx, previous, output)
	}
	receipt, err := d.readReceipt()
	if err != nil {
		return err
	}
	if receipt == nil {
		return errors.New("restore the existing Docker receipt before changing versions")
	}
	from, err := d.artifact(receipt.Image)
	if err != nil {
		return err
	}
	to, err := d.targetArtifact()
	if err != nil {
		return err
	}
	if direction == "upgrade" && from.Image == to.Image {
		current, err := d.inspect(ctx)
		if err != nil || current == nil {
			return errors.New("the saved image matches this installer, but the exact owned container could not be verified")
		}
		for _, name := range []string{d.stateVolume, d.credentialsVolume} {
			if err := d.ownedVolume(ctx, name, false); err != nil {
				return err
			}
		}
		fmt.Fprintln(output, "This installation already uses this installer's pinned image. No newer approved target is supplied; nothing was changed.")
		return nil
	}
	if !paused {
		return errors.New("pause the protected application and acknowledge --application-paused before changing versions")
	}
	if previous != nil {
		if err := d.archiveTransition(*previous); err != nil {
			return err
		}
	}
	identity, err := generateDeploymentToken()
	if err != nil {
		return err
	}
	id, _ := tokenIdentity(identity)
	value := dockerTransition{FormatVersion: 1, ID: id, Owner: d.owner, Direction: direction, Phase: "planned", FromImage: from.Image, ToImage: to.Image, HighestWritten: receipt.HighestWritten, SequenceFloor: receipt.SequenceFloor}
	current, err := d.inspect(ctx)
	if err != nil || current == nil {
		return errors.New("the exact current owned container must be restored before a version transition")
	}
	value.FromID = current.ID
	if direction == "rollback" {
		if previous == nil || previous.Direction != "upgrade" || previous.ToImage != from.Image || previous.ToID != current.ID {
			return errors.New("there is no exact retained approved predecessor for rollback")
		}
		to, err = d.artifact(previous.FromImage)
		if err != nil {
			return err
		}
		value.ToImage, value.ToID = to.Image, previous.FromID
		value.RetainedTargetName = d.container + "-previous-" + previous.ID
		retained, err := d.inspectReference(ctx, value.ToID, to)
		if err != nil || retained.ID != value.ToID || retained.State.Running || retained.Name != "/"+value.RetainedTargetName {
			return errors.New("the exact retained predecessor is unavailable or not stopped")
		}
	}
	if !to.Reads.reads(value.HighestWritten.merge(to.Writes)) {
		return errors.New("the approved target cannot read every possibly written journal format; rollback never restores older state")
	}
	for _, name := range []string{d.stateVolume, d.credentialsVolume} {
		if err := d.ownedVolume(ctx, name, false); err != nil {
			return err
		}
	}
	if err := d.verifyArtifact(ctx, to, true, output); err != nil {
		return err
	}
	if err := d.saveTransition(value); err != nil {
		return err
	}
	return d.resumeTransition(ctx, &value, output)
}
func (d *dockerInstallation) resumeTransition(ctx context.Context, value *dockerTransition, output io.Writer) error {
	from, err := d.artifact(value.FromImage)
	if err != nil {
		return err
	}
	to, err := d.artifact(value.ToImage)
	if err != nil {
		return err
	}
	if value.Direction == "upgrade" {
		target, err := d.targetArtifact()
		if err != nil || target.Image != to.Image {
			return errors.New("resume this transition with the installer that selected its exact target")
		}
	}
	if !to.Reads.reads(value.HighestWritten.merge(to.Writes)) {
		return errors.New("target journal compatibility does not cover the retained write floor")
	}
	for _, name := range []string{d.stateVolume, d.credentialsVolume} {
		if err := d.ownedVolume(ctx, name, false); err != nil {
			return err
		}
	}
	if err := d.verifyArtifact(ctx, to, true, output); err != nil {
		return err
	}
	old, err := d.inspectReference(ctx, value.FromID, from)
	if err != nil || old.ID != value.FromID {
		return errors.New("the exact original container is unavailable; retained volumes were not recreated")
	}
	backup := d.container + "-previous-" + value.ID
	if old.Name != "/"+d.container && old.Name != "/"+backup {
		return errors.New("the original container name changed outside this transition")
	}
	if old.State.Running {
		if value.Phase != "planned" {
			return errors.New("the retained predecessor unexpectedly restarted; no version transition was continued")
		}
		if _, err := d.command(ctx, nil, "stop", "--time", "15", old.ID); err != nil {
			return errors.New("Docker stop could not be confirmed; no version transition was promoted")
		}
	}
	old, err = d.inspectReference(ctx, value.FromID, from)
	if err != nil || old.ID != value.FromID || old.State.Running {
		return errors.New("the original container is not verified stopped")
	}
	// If a target start was attempted, stop it before inspecting the latest state.
	if value.ToID != "" {
		target, err := d.inspectReference(ctx, value.ToID, to)
		if err != nil {
			return err
		}
		if target.State.Running && value.Phase != "promoted" {
			return errors.New("the target unexpectedly started outside the saved transition")
		}
		if target.State.Running {
			if _, err := d.command(ctx, nil, "stop", "--time", "15", target.ID); err != nil {
				return errors.New("target stop is unconfirmed; retained state was not inspected")
			}
		}
		target, err = d.inspectReference(ctx, value.ToID, to)
		if err != nil || target.State.Running {
			return errors.New("the target is not verified stopped")
		}
	}
	users, err := d.command(ctx, nil, "ps", "--no-trunc", "--format", "{{.ID}}", "--filter", "volume="+d.stateVolume)
	if err != nil || strings.TrimSpace(string(users)) != "" {
		return errors.New("retained state is mounted by a running container; stop its owning process before inspecting or changing versions")
	}
	actual, floor, err := d.inspectState(ctx, old.ID)
	if err != nil {
		return err
	}
	if floor < value.SequenceFloor || !to.Reads.reads(actual.merge(value.HighestWritten)) {
		return errors.New("actual retained state is incompatible or its sequence floor regressed; no state was restored")
	}
	value.HighestWritten = value.HighestWritten.merge(actual)
	value.SequenceFloor = floor
	if value.Phase == "planned" {
		value.Phase = "stopped"
	}
	if err := d.saveTransition(*value); err != nil {
		return err
	}
	if old.Name == "/"+d.container {
		if _, err := d.command(ctx, nil, "rename", old.ID, backup); err != nil {
			return errors.New("predecessor rename is unconfirmed; resume the saved transition")
		}
	}
	old, err = d.inspectReference(ctx, value.FromID, from)
	if err != nil || old.Name != "/"+backup || old.State.Running {
		return errors.New("the stopped predecessor rename could not be verified")
	}
	if value.Phase == "stopped" {
		value.Phase = "renamed"
		if err := d.saveTransition(*value); err != nil {
			return err
		}
	}
	var target *dockerContainer
	if value.Direction == "rollback" {
		target, err = d.inspectReference(ctx, value.ToID, to)
		if err != nil || target.State.Running {
			return errors.New("the retained rollback target is not verified stopped")
		}
		if target.Name == "/"+value.RetainedTargetName {
			if _, err := d.command(ctx, nil, "rename", target.ID, d.container); err != nil {
				return errors.New("rollback rename is unconfirmed; resume the same transition")
			}
		} else if target.Name != "/"+d.container {
			return errors.New("the retained rollback target name changed")
		}
		target, err = d.inspectReference(ctx, value.ToID, to)
	} else {
		target, err = d.containerNamed(ctx, d.container, to)
		if err != nil {
			return err
		}
		if target == nil {
			if value.ToID != "" {
				return errors.New("the saved target disappeared; it was not silently recreated")
			}
			if _, err := d.command(ctx, nil, d.createArguments(d.container, to.Image, value.ID)...); err != nil {
				return errors.New("target creation is unconfirmed; resume the saved transition")
			}
			target, err = d.containerNamed(ctx, d.container, to)
		}
		if err == nil && target != nil && target.Config.Labels[transitionLabel] != value.ID {
			return errors.New("the target does not belong to this exact saved transition")
		}
	}
	if err != nil || target == nil || target.Name != "/"+d.container || target.State.Running || (value.ToID != "" && target.ID != value.ToID) {
		return errors.New("the exact stopped target could not be verified")
	}
	value.ToID = target.ID
	value.HighestWritten = value.HighestWritten.merge(to.Writes)
	value.Phase = "created"
	if err := d.saveTransition(*value); err != nil {
		return err
	}
	if err := d.saveReceipt(dockerReceipt{FormatVersion: 1, Owner: d.owner, Image: to.Image, HighestWritten: value.HighestWritten, SequenceFloor: value.SequenceFloor}); err != nil {
		return errors.New("target receipt promotion is incomplete; resume the saved transition")
	}
	value.Phase = "promoted"
	if err := d.saveTransition(*value); err != nil {
		return err
	}
	if _, err := d.command(ctx, nil, "start", target.ID); err != nil {
		return errors.New("version transition is promoted but target start is unconfirmed; resume the saved transition")
	}
	target, err = d.inspectReference(ctx, target.ID, to)
	if err != nil || target.ID != value.ToID || target.Name != "/"+d.container || !target.State.Running {
		return errors.New("promoted target start could not be verified; do not route application calls")
	}
	value.Phase = "complete"
	if err := d.saveTransition(*value); err != nil {
		return errors.New("target is running but transition completion was not retained; resume before other installation changes")
	}
	fmt.Fprintln(output, "Pinned version transition installed. State, queues, journals, keys, credentials and the accepted sequence floor were retained; the predecessor remains stopped.")
	health, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if _, err := d.command(health, nil, "exec", target.ID, "/usr/local/bin/authrail-container", "health"); err != nil {
		return errors.New("version transition is installed but usable signed rules are unconfirmed; keep the protected application paused and check installation status")
	}
	fmt.Fprintln(output, "Signed rules are usable. The application owner must recreate/rejoin its paused executor to this container's new network namespace before resuming protected requests. No application or business effect was restarted by this command.")
	return nil
}
