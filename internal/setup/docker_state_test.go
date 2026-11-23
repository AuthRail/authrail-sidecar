package setup

import (
	"archive/tar"
	"bytes"
	"strings"
	"testing"
)

func TestDockerStateInspectionRefusesMissingFormatsIdentityAndUnsafeFiles(t *testing.T) {
	value := connection{OrganisationID: "org", DeploymentID: "deployment"}
	valid := `{"formatVersion":1,"organisationId":"org","deploymentId":"deployment","floor":12}`
	for _, item := range []struct {
		name, content string
		header        tar.Header
	}{
		{"missing floor", strings.ReplaceAll(valid, `,"floor":12`, ""), tar.Header{Name: "state.json", Mode: 0600, Uid: 10001, Gid: 10001}},
		{"wrong identity", strings.ReplaceAll(valid, `"org"`, `"different"`), tar.Header{Name: "state.json", Mode: 0600, Uid: 10001, Gid: 10001}},
		{"missing trajectory", strings.TrimSuffix(valid, "}") + `,"trajectoryLedgerStarted":true}`, tar.Header{Name: "state.json", Mode: 0600, Uid: 10001, Gid: 10001}},
		{"symlink", valid, tar.Header{Name: "state.json", Typeflag: tar.TypeSymlink, Linkname: "/other/private"}},
		{"unknown state", valid, tar.Header{Name: "new-unknown-journal", Mode: 0600, Uid: 10001, Gid: 10001}},
		{"public state", valid, tar.Header{Name: "state.json", Mode: 0644, Uid: 10001, Gid: 10001}},
	} {
		t.Run(item.name, func(t *testing.T) {
			var data bytes.Buffer
			writer := tar.NewWriter(&data)
			header := item.header
			if header.Typeflag != tar.TypeSymlink {
				header.Size = int64(len(item.content))
			}
			if err := writer.WriteHeader(&header); err != nil {
				t.Fatal(err)
			}
			if header.Typeflag != tar.TypeSymlink {
				if _, err := writer.Write([]byte(item.content)); err != nil {
					t.Fatal(err)
				}
			}
			if err := writer.Close(); err != nil {
				t.Fatal(err)
			}
			if _, _, err := inspectDockerState(data.Bytes(), value); err == nil {
				t.Fatal("unsafe retained state accepted")
			}
		})
	}
}
