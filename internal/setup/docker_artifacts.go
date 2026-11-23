package setup

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
)

// These profiles describe every retained journal, not only state.json. A release
// must review semantic compatibility before adding an approved artifact here.
// Reads declares verified support for every positive format through each bound;
// a higher version number alone does not establish backward compatibility.
type dockerStateFormats struct {
	State           int `json:"state"`
	Observations    int `json:"observations"`
	Trajectory      int `json:"trajectory"`
	ObservationGaps int `json:"observationGaps"`
	ExecutionGaps   int `json:"executionGaps"`
}

func (f dockerStateFormats) valid() bool {
	return f.State > 0 && f.Observations > 0 && f.Trajectory > 0 && f.ObservationGaps > 0 && f.ExecutionGaps > 0
}
func (f dockerStateFormats) reads(other dockerStateFormats) bool {
	return f.State >= other.State && f.Observations >= other.Observations && f.Trajectory >= other.Trajectory && f.ObservationGaps >= other.ObservationGaps && f.ExecutionGaps >= other.ExecutionGaps
}
func (f dockerStateFormats) merge(other dockerStateFormats) dockerStateFormats {
	return dockerStateFormats{max(f.State, other.State), max(f.Observations, other.Observations), max(f.Trajectory, other.Trajectory), max(f.ObservationGaps, other.ObservationGaps), max(f.ExecutionGaps, other.ExecutionGaps)}
}

type dockerArtifact struct {
	Image, Version, Revision string
	Reads, Writes            dockerStateFormats
}

var approvedDockerArtifacts = []dockerArtifact{{Image: publishedImage, Version: "0.1.0", Revision: "5547cc5041558aaa23437b484e7a789600de6c5e", Reads: dockerStateFormats{1, 1, 1, 1, 1}, Writes: dockerStateFormats{1, 1, 1, 1, 1}}}

func (d *dockerInstallation) artifact(image string) (dockerArtifact, error) {
	values := d.artifacts
	if values == nil {
		values = approvedDockerArtifacts
	}
	for _, value := range values {
		if value.Image == image {
			return value, nil
		}
	}
	return dockerArtifact{}, errors.New("this image is not in this installer's approved compatibility catalogue; existing state was retained")
}
func (d *dockerInstallation) targetArtifact() (dockerArtifact, error) {
	image := d.targetImage
	if image == "" {
		image = publishedImage
	}
	return d.artifact(image)
}

type dockerReceipt struct {
	FormatVersion  int                `json:"formatVersion"`
	Owner          string             `json:"owner"`
	Image          string             `json:"image"`
	HighestWritten dockerStateFormats `json:"highestWritten"`
	SequenceFloor  int64              `json:"sequenceFloor"`
}

func (d *dockerInstallation) readReceipt() (*dockerReceipt, error) {
	root, err := privateRoot(d.directory)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	if _, err := root.Lstat("native-installation"); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("this directory has a native installation; its state was retained")
	}
	data, err := readPrivate(root, "docker-installation")
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var receipt dockerReceipt
	if strings.HasPrefix(string(data), "{") {
		if decodePrivateJSON(data, &receipt) != nil || receipt.FormatVersion != 1 || receipt.Owner != d.owner || !receipt.HighestWritten.valid() || receipt.SequenceFloor < 0 {
			return nil, errors.New("the private Docker receipt is invalid")
		}
	} else {
		parts := strings.Split(string(data), "\n")
		if len(parts) != 3 || parts[0] != d.owner || parts[2] != "" {
			return nil, errors.New("the saved Docker installation does not match this configuration")
		}
		artifact, err := d.artifact(parts[1])
		if err != nil {
			return nil, err
		}
		receipt = dockerReceipt{FormatVersion: 1, Owner: d.owner, Image: artifact.Image, HighestWritten: artifact.Writes}
	}
	artifact, err := d.artifact(receipt.Image)
	if err != nil {
		return nil, err
	}
	if !artifact.Reads.reads(receipt.HighestWritten) {
		return nil, errors.New("the saved image cannot read the retained journal compatibility floor")
	}
	return &receipt, nil
}
func (d *dockerInstallation) saveReceipt(value dockerReceipt) error {
	root, err := privateRoot(d.directory)
	if err != nil {
		return err
	}
	defer root.Close()
	data, err := json.Marshal(value)
	if err != nil {
		return err
	}
	return replacePrivate(root, "docker-installation", append(data, '\n'))
}
func (d *dockerInstallation) installedArtifact() (dockerArtifact, error) {
	receipt, err := d.readReceipt()
	if err != nil {
		return dockerArtifact{}, err
	}
	if receipt == nil {
		return d.targetArtifact()
	}
	return d.artifact(receipt.Image)
}
