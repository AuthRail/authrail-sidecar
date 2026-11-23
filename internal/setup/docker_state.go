package setup

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"strings"
)

// Inspect only a verified stopped container. The bounded archive stays in memory;
// no private assertions, queue bodies or credentials are logged or restored.
func (d *dockerInstallation) inspectState(ctx context.Context, id string) (dockerStateFormats, int64, error) {
	args := []string{"cp", id + ":/var/lib/authrail/.", "-"}
	var data []byte
	var err error
	if d.commandRunner != nil {
		data, err = d.command(ctx, nil, args...)
	} else {
		data, err = dockerCommandBounded(ctx, nil, 96*1024*1024, args...)
	}
	if err != nil {
		return dockerStateFormats{}, 0, errors.New("the stopped retained state could not be inspected; it was not changed")
	}
	return inspectDockerState(data, d.connection)
}
func inspectDockerState(data []byte, value connection) (dockerStateFormats, int64, error) {
	if len(data) > 96*1024*1024 {
		return dockerStateFormats{}, 0, errors.New("retained state archive exceeds its bound")
	}
	reader := tar.NewReader(bytes.NewReader(data))
	seen := map[string]bool{}
	var formats dockerStateFormats
	var floor int64
	var trajectoryRequired bool
	limits := map[string]int64{"state.json": (2 << 20) + 4096, "state.json.observations": 40 << 20, "state.json.trajectory": 8 << 20, "state.json.observation-gaps": 16 << 20, "state.json.execution-gaps": 16 << 20, "state.json.lock": 4096}
	for {
		header, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return formats, floor, errors.New("retained state archive is invalid")
		}
		name := strings.TrimPrefix(header.Name, "./")
		if header.Typeflag == tar.TypeDir && (name == "." || name == "") {
			if header.Mode&0077 != 0 || header.Uid != 10001 || header.Gid != 10001 {
				return formats, floor, errors.New("retained state directory is not private and owned")
			}
			continue
		}
		limit, known := limits[name]
		if strings.HasPrefix(name, ".authrail-state-") || strings.HasPrefix(name, ".authrail-observe-") {
			limit = 40 << 20
			known = true
		}
		if !known || seen[name] || header.Typeflag != tar.TypeReg || header.Mode&0077 != 0 || header.Uid != 10001 || header.Gid != 10001 || header.Size < 0 || header.Size > limit {
			return formats, floor, errors.New("retained state contains unsafe, unknown or oversized files; nothing was removed")
		}
		seen[name] = true
		if name == "state.json.lock" || strings.HasPrefix(name, ".authrail-") {
			continue
		}
		content, err := io.ReadAll(io.LimitReader(reader, limit+1))
		if err != nil || int64(len(content)) > limit {
			return formats, floor, errors.New("retained state file exceeds its bound")
		}
		var metadata struct {
			FormatVersion           int    `json:"formatVersion"`
			OrganisationID          string `json:"organisationId"`
			DeploymentID            string `json:"deploymentId"`
			Floor                   *int64 `json:"floor"`
			TrajectoryLedgerStarted bool   `json:"trajectoryLedgerStarted"`
		}
		if json.Unmarshal(content, &metadata) != nil || metadata.FormatVersion < 1 || metadata.OrganisationID != value.OrganisationID || metadata.DeploymentID != value.DeploymentID {
			return formats, floor, errors.New("retained state identity or format is invalid")
		}
		switch name {
		case "state.json":
			formats.State = metadata.FormatVersion
			if metadata.Floor == nil {
				return formats, floor, errors.New("accepted sequence floor is missing")
			}
			floor = *metadata.Floor
			trajectoryRequired = metadata.TrajectoryLedgerStarted
		case "state.json.observations":
			formats.Observations = metadata.FormatVersion
		case "state.json.trajectory":
			formats.Trajectory = metadata.FormatVersion
		case "state.json.observation-gaps":
			formats.ObservationGaps = metadata.FormatVersion
		case "state.json.execution-gaps":
			formats.ExecutionGaps = metadata.FormatVersion
		}
	}
	if formats.State == 0 || floor < 0 || (trajectoryRequired && formats.Trajectory == 0) {
		return formats, floor, errors.New("required retained state is missing; no empty replacement was created")
	}
	return formats, floor, nil
}
