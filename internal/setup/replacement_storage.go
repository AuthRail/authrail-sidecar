package setup

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

type credentialMetadata struct {
	ID            string    `json:"id"`
	Generation    int       `json:"generation"`
	ExpiresAt     time.Time `json:"expiresAt"`
	ReplacementOf string    `json:"replacementOfCredentialId,omitempty"`
}
type replacementIntent struct {
	ExpectedCredentialID  string `json:"expectedCredentialId"`
	ExpectedGeneration    int    `json:"expectedGeneration,omitempty"`
	ExecutorKeySHA256     string `json:"executorKeySha256"`
	CandidateCredentialID string `json:"candidateCredentialId"`
	CandidateSHA256       string `json:"candidateSha256"`
}

func (r replacementIntent) valid(legacy bool) bool {
	return identifier.MatchString(r.ExpectedCredentialID) && identifier.MatchString(r.CandidateCredentialID) && r.ExpectedCredentialID != r.CandidateCredentialID && fingerprint.MatchString(r.ExecutorKeySHA256) && fingerprint.MatchString(r.CandidateSHA256) && ((legacy && r.ExpectedGeneration == 0) || r.ExpectedGeneration >= 1 && r.ExpectedGeneration < 2147483647)
}

type credentialReplacement struct {
	FormatVersion     int                 `json:"formatVersion"`
	APIURL            string              `json:"apiUrl"`
	OrganisationID    string              `json:"organisationId"`
	DeploymentID      string              `json:"deploymentId"`
	Intent            replacementIntent   `json:"intent"`
	PredecessorSHA256 string              `json:"predecessorSha256"`
	Phase             string              `json:"phase"`
	DockerContainerID string              `json:"dockerContainerId,omitempty"`
	RestartDocker     bool                `json:"restartDocker,omitempty"`
	Credential        *credentialMetadata `json:"credential,omitempty"`
}

func tokenIdentity(token string) (string, error) {
	match := deploymentTokenPattern.FindStringSubmatch(token)
	if len(match) != 2 {
		return "", errors.New("saved deployment credential is invalid")
	}
	raw := strings.Split(token, ".")[2]
	data, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil || len(data) != 32 || base64.RawURLEncoding.EncodeToString(data) != raw {
		return "", errors.New("saved deployment credential is invalid")
	}
	return match[1], nil
}
func credentialDigest(token string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(token))) }
func decodePrivateJSON(data []byte, target interface{}) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil {
		return errors.New("private replacement metadata is invalid")
	}
	var extra json.RawMessage
	if decoder.Decode(&extra) != io.EOF {
		return errors.New("private replacement metadata has trailing content")
	}
	return nil
}
func replacePrivate(root *os.Root, name string, data []byte) error {
	if _, err := readPrivate(root, name); errors.Is(err, os.ErrNotExist) {
		return createPrivate(root, name, data)
	} else if err != nil {
		return err
	}
	temp := ".replacement-" + randomValue()
	if err := createPrivate(root, temp, data); err != nil {
		return err
	}
	defer root.Remove(temp)
	if err := root.Rename(temp, name); err != nil {
		return errors.New("cannot atomically promote private replacement metadata")
	}
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer dir.Close()
	return dir.Sync()
}
func saveReplacement(root *os.Root, journal credentialReplacement) error {
	data, err := json.MarshalIndent(journal, "", "  ")
	if err != nil {
		return err
	}
	return replacePrivate(root, "credential-replacement.json", append(data, '\n'))
}
func saveCredentialMetadata(root *os.Root, metadata credentialMetadata) error {
	if !identifier.MatchString(metadata.ID) || metadata.Generation < 1 || metadata.ExpiresAt.IsZero() {
		return errors.New("credential metadata is invalid")
	}
	data, err := json.Marshal(metadata)
	if err != nil {
		return err
	}
	return replacePrivate(root, "credential-metadata.json", append(data, '\n'))
}
func stageReplacement(root *os.Root, origin string, value connection, key applicationKey) (credentialReplacement, string, error) {
	raw, err := readPrivate(root, "deployment-token")
	if err != nil {
		return credentialReplacement{}, "", err
	}
	local := strings.TrimRight(string(raw), "\r\n")
	localID, err := tokenIdentity(local)
	if err != nil {
		return credentialReplacement{}, "", err
	}
	existing, err := readPrivate(root, "credential-replacement.json")
	if err == nil {
		var journal credentialReplacement
		if err := decodePrivateJSON(existing, &journal); err != nil {
			return journal, "", err
		}
		if journal.FormatVersion != 1 || journal.APIURL != origin || journal.OrganisationID != value.OrganisationID || journal.DeploymentID != value.DeploymentID || journal.Intent.ExecutorKeySHA256 != key.Fingerprint || !journal.Intent.valid(true) || !fingerprint.MatchString(journal.PredecessorSHA256) {
			return journal, "", errors.New("saved replacement belongs to a different installation or is invalid")
		}
		switch journal.Phase {
		case "staged", "dispatching", "committed", "promoted", "volume_updating", "complete":
		default:
			return journal, "", errors.New("saved replacement phase is unsupported")
		}
		candidate, err := readPrivate(root, "credential-candidate-"+journal.Intent.CandidateCredentialID)
		if err != nil {
			return journal, "", err
		}
		token := strings.TrimRight(string(candidate), "\r\n")
		id, err := tokenIdentity(token)
		if err != nil || id != journal.Intent.CandidateCredentialID || credentialDigest(token) != journal.Intent.CandidateSHA256 {
			return journal, "", errors.New("saved replacement candidate changed; existing files were retained")
		}
		if !(localID == journal.Intent.ExpectedCredentialID && credentialDigest(local) == journal.PredecessorSHA256 || localID == id && credentialDigest(local) == journal.Intent.CandidateSHA256) {
			return journal, "", errors.New("installed credential differs from the retained replacement; no predecessor was rebased")
		}
		if journal.Phase != "complete" {
			return journal, token, nil
		}
		// A completed transition is retained separately before a deliberately new command.
		if err := createPrivate(root, "credential-replacement-"+id+".json", existing); err != nil {
			stored, readErr := readPrivate(root, "credential-replacement-"+id+".json")
			if readErr != nil || !bytes.Equal(stored, existing) {
				return journal, "", err
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return credentialReplacement{}, "", err
	}
	generation := 0
	if data, err := readPrivate(root, "credential-metadata.json"); err == nil {
		var metadata credentialMetadata
		if decodePrivateJSON(data, &metadata) != nil || metadata.ID != localID || metadata.Generation < 1 || metadata.Generation >= 2147483647 {
			return credentialReplacement{}, "", errors.New("saved credential metadata differs from the installed token")
		}
		generation = metadata.Generation
	} else if !errors.Is(err, os.ErrNotExist) {
		return credentialReplacement{}, "", err
	}
	token, err := generateDeploymentToken()
	if err != nil {
		return credentialReplacement{}, "", err
	}
	id, _ := tokenIdentity(token)
	journal := credentialReplacement{FormatVersion: 1, APIURL: origin, OrganisationID: value.OrganisationID, DeploymentID: value.DeploymentID, Intent: replacementIntent{ExpectedCredentialID: localID, ExpectedGeneration: generation, ExecutorKeySHA256: key.Fingerprint, CandidateCredentialID: id, CandidateSHA256: credentialDigest(token)}, PredecessorSHA256: credentialDigest(local), Phase: "staged"}
	if err := createPrivate(root, "credential-candidate-"+id, []byte(token+"\n")); err != nil {
		return journal, "", err
	}
	if err := saveReplacement(root, journal); err != nil {
		return journal, "", err
	}
	return journal, token, nil
}

func installationLock(directory string) (*os.File, error) {
	root, err := privateRoot(directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	return lockPrivateFile(root, ".installation.lock")
}

// A staged candidate has not been dispatched. Once dispatch can have happened,
// only the replacement owner may verify/promote its candidate before any start.
func checkReplacementStart(directory string) error {
	if err := checkDockerTransitionStart(directory); err != nil {
		return err
	}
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
	var journal credentialReplacement
	if decodePrivateJSON(data, &journal) != nil || journal.FormatVersion != 1 || (journal.Phase != "staged" && journal.Phase != "complete") {
		return errors.New("credential replacement is incomplete; rerun installation replace-credential with this directory before setup or restart")
	}
	return nil
}

func promoteReplacement(root *os.Root, journal *credentialReplacement, token string, metadata credentialMetadata) error {
	if metadata.ID != journal.Intent.CandidateCredentialID || metadata.Generation != journal.Intent.ExpectedGeneration+1 || !metadata.ExpiresAt.After(time.Now()) || credentialDigest(token) != journal.Intent.CandidateSHA256 {
		return errors.New("replacement metadata or candidate differs from the confirmed intent")
	}
	data, err := readPrivate(root, "deployment-token")
	if err != nil {
		return err
	}
	local := strings.TrimRight(string(data), "\r\n")
	digest := credentialDigest(local)
	if digest != journal.PredecessorSHA256 && digest != journal.Intent.CandidateSHA256 {
		return errors.New("the installed credential changed before promotion; no replacement was rebased")
	}
	if err := replacePrivate(root, "deployment-token", []byte(token+"\n")); err != nil {
		return err
	}
	if err := saveCredentialMetadata(root, metadata); err != nil {
		return err
	}
	journal.Credential = &metadata
	if journal.Phase != "volume_updating" {
		journal.Phase = "promoted"
	}
	return saveReplacement(root, *journal)
}
