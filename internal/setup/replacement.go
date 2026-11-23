package setup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func replacementQuery(journal credentialReplacement) url.Values {
	intent := journal.Intent
	query := url.Values{"intent": {"credential_replacement"}, "organisationId": {journal.OrganisationID}, "deploymentId": {journal.DeploymentID}, "expectedCredentialId": {intent.ExpectedCredentialID}, "executorKeySha256": {intent.ExecutorKeySHA256}, "candidateCredentialId": {intent.CandidateCredentialID}, "candidateSha256": {intent.CandidateSHA256}}
	if intent.ExpectedGeneration > 0 {
		query.Set("expectedGeneration", strconv.Itoa(intent.ExpectedGeneration))
	}
	return query
}
func bindReplacementGrant(journal *credentialReplacement, value grant) error {
	if value.Purpose != "credential_replacement" || value.Replacement == nil || value.OrganisationID != journal.OrganisationID || value.DeploymentID != journal.DeploymentID {
		return errors.New("browser confirmation does not match this installation's replacement")
	}
	expected := journal.Intent
	actual := *value.Replacement
	if expected.ExpectedGeneration == 0 {
		expected.ExpectedGeneration = actual.ExpectedGeneration
	}
	if expected != actual || !actual.valid(false) {
		return errors.New("browser confirmation changed the saved predecessor or candidate; existing files were retained")
	}
	journal.Intent = expected
	return nil
}

// Called while holding the installation lock, never a Runtime journal lock.
func replaceCredential(parent context.Context, directory, origin string, value connection, noBrowser bool, output io.Writer) error {
	if err := checkDockerTransitionStart(directory); err != nil {
		return err
	}
	root, err := privateRoot(directory)
	if err != nil {
		return err
	}
	defer root.Close()
	for _, name := range []string{"executor-private.pem", "executor-public.pem"} {
		if _, err := readPrivate(root, name); err != nil {
			return errors.New("restore the retained application keys before replacing deployment access")
		}
	}
	key, err := prepareKey(directory)
	if err != nil {
		return err
	}
	if err := checkConnection(directory, origin, value); err != nil {
		return err
	}
	kind := "connection"
	if data, err := readPrivate(root, "installation-kind"); err == nil {
		kind = string(data)
		if kind == "native\n" {
			kind = "native"
		} else if kind == "docker\n" {
			kind = "docker"
		} else {
			return errors.New("saved installation runtime is invalid")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if kind == "connection" {
		if _, err := root.Lstat("docker-installation"); err == nil {
			kind = "docker"
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if _, err := root.Lstat("native-installation"); err == nil {
			if kind == "docker" {
				return errors.New("installation has conflicting native and Docker receipts")
			}
			kind = "native"
		} else if !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	var docker *dockerInstallation
	var container *dockerContainer
	if kind == "docker" {
		docker, err = dockerFor(directory, origin, value)
		if err != nil {
			return err
		}
		container, err = docker.replacementContainer(parent)
		if err != nil {
			return err
		}
	} else if kind == "native" {
		if err := nativeStopped(directory); err != nil {
			return err
		}
	}
	journal, token, err := stageReplacement(root, origin, value, key)
	if err != nil {
		return err
	}
	if docker != nil {
		if journal.DockerContainerID != "" && journal.DockerContainerID != container.ID {
			return errors.New("the saved replacement belongs to a different owned container; retained files were not rebased")
		}
		if err := docker.validateReplacementToken(parent, container.ID, journal, token, journal.Phase == "volume_updating"); err != nil {
			return err
		}
		journal.DockerContainerID = container.ID
		journal.RestartDocker = journal.RestartDocker || container.State.Running
		if err := saveReplacement(root, journal); err != nil {
			return err
		}
	}
	c, err := newClient(origin)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(parent, 15*time.Minute)
	defer cancel()
	fmt.Fprintln(output, "Review replacement of this installation's exact deployment credential in AuthRail. Pause its protected application before confirming. The private candidate is retained if delivery is interrupted.")
	if err := c.authorizeBrowser(ctx, noBrowser, replacementQuery(journal), output); err != nil {
		return err
	}
	if err := bindReplacementGrant(&journal, c.grant); err != nil {
		return err
	}
	if err := saveReplacement(root, journal); err != nil {
		return err
	}
	current, err := c.connection(ctx)
	if err != nil {
		return err
	}
	if current.CurrentCredential == nil || !(current.CurrentCredential.ID == journal.Intent.ExpectedCredentialID && current.CurrentCredential.Generation == journal.Intent.ExpectedGeneration || current.CurrentCredential.ID == journal.Intent.CandidateCredentialID && current.CurrentCredential.Generation == journal.Intent.ExpectedGeneration+1) {
		return errors.New("the current credential changed; this replacement was not rebased")
	}
	if docker != nil {
		if err := docker.stopReplacement(ctx, journal.DockerContainerID); err != nil {
			return err
		}
	} else if kind == "native" {
		if err := nativeStopped(directory); err != nil {
			return err
		}
	}
	if journal.Phase == "staged" {
		journal.Phase = "dispatching"
		if err := saveReplacement(root, journal); err != nil {
			return err
		}
	}
	metadata, err := c.registerReplacement(ctx, journal, token)
	if err != nil {
		return errors.New("credential replacement could not be confirmed; rerun replace-credential to check the same saved candidate. Existing state and replacement files were retained")
	}
	journal.Credential = &metadata
	if journal.Phase != "volume_updating" {
		journal.Phase = "committed"
	}
	if err := saveReplacement(root, journal); err != nil {
		return err
	}
	// A short native state lease fences raw foreground starts during promotion only.
	var stateLease *os.File
	if kind == "native" {
		stateLease, err = lockStoppedNative(directory)
		if err != nil {
			return fmt.Errorf("replacement is committed, but native installation is not stopped; resume the saved candidate: %w", err)
		}
		defer stateLease.Close()
	}
	if err := promoteReplacement(root, &journal, token, metadata); err != nil {
		return errors.New("replacement is committed but local promotion failed; keep the installation stopped and rerun replace-credential")
	}
	if docker != nil {
		journal.Phase = "volume_updating"
		if err := saveReplacement(root, journal); err != nil {
			return err
		}
		if err := docker.installReplacement(ctx, journal, token); err != nil {
			return fmt.Errorf("replacement is committed; Docker secret installation or restart is incomplete. Rerun replace-credential to resume the same candidate: %w", err)
		}
	}
	journal.Phase = "complete"
	if err := saveReplacement(root, journal); err != nil {
		return err
	}
	if docker != nil {
		fmt.Fprintln(output, "Credential replacement installed in the verified owned Docker installation. Its exact image and state volume were retained; protected effects and report delivery require separate checks.")
	} else {
		fmt.Fprintln(output, "Credential replacement saved privately. Native Runtime remains stopped; use installation run with this same directory to restart in the foreground. State and queued reports were retained.")
	}
	return nil
}

func (c *client) registerReplacement(ctx context.Context, journal credentialReplacement, token string) (credentialMetadata, error) {
	checked := journal
	if err := bindReplacementGrant(&checked, c.grant); err != nil || checked.Intent != journal.Intent || credentialDigest(token) != journal.Intent.CandidateSHA256 {
		return credentialMetadata{}, errors.New("replacement dispatch differs from the exact confirmed candidate")
	}
	var result struct {
		Credential credentialMetadata `json:"credential"`
	}
	if err := c.request(ctx, http.MethodPost, "/runtime/setup/credential/replacement", map[string]string{"token": token}, &result); err != nil {
		return credentialMetadata{}, err
	}
	metadata := result.Credential
	if metadata.ID != journal.Intent.CandidateCredentialID || metadata.Generation != journal.Intent.ExpectedGeneration+1 || !metadata.ExpiresAt.After(time.Now()) {
		return credentialMetadata{}, errors.New("AuthRail returned unexpected replacement metadata; keep the installation stopped and resume this saved candidate")
	}
	return metadata, nil
}

func lockStoppedNative(directory string) (*os.File, error) {
	state := filepath.Join(directory, "native-state")
	info, err := os.Lstat(state)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("native state is missing or unsafe; it was not recreated")
	}
	root, err := os.OpenRoot(state)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if _, err := readPrivate(root, "state.json.lock"); err != nil {
		return nil, errors.New("native process ownership cannot be verified; run the current foreground installation owner, then stop it before replacement")
	}
	return lockPrivateFile(root, "state.json.lock")
}
func nativeStopped(directory string) error {
	lease, err := lockStoppedNative(directory)
	if err != nil {
		return err
	}
	return lease.Close()
}
