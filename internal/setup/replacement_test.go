package setup

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func replacementFixture(t *testing.T) (string, *os.Root, applicationKey, connection) {
	t.Helper()
	directory, key := nativeFixture(t)
	root, err := privateRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return directory, root, key, connection{OrganisationID: "11111111-1111-4111-8111-111111111111", DeploymentID: "22222222-2222-4222-8222-222222222222", TrustedPins: []string{strings.Repeat("a", 64)}}
}
func exactReplacementGrant(journal credentialReplacement, generation int) grant {
	intent := journal.Intent
	intent.ExpectedGeneration = generation
	return grant{OrganisationID: journal.OrganisationID, DeploymentID: journal.DeploymentID, Purpose: "credential_replacement", Replacement: &intent}
}

func TestReplacementFencesRestartAfterDispatchAndRetainsPartialVolumeRecovery(t *testing.T) {
	directory, root, key, value := replacementFixture(t)
	j, token, err := stageReplacement(root, "https://api.example", value, key)
	if err != nil {
		t.Fatal(err)
	}
	if err := checkReplacementStart(directory); err != nil {
		t.Fatal("undispatched candidate blocked old Runtime", err)
	}
	for _, phase := range []string{"dispatching", "committed", "promoted", "volume_updating"} {
		j.Phase = phase
		if err := saveReplacement(root, j); err != nil {
			t.Fatal(err)
		}
		if err := checkReplacementStart(directory); err == nil {
			t.Fatalf("%s allowed an unverified normal restart", phase)
		}
	}
	j.Intent.ExpectedGeneration = 2
	metadata := credentialMetadata{ID: j.Intent.CandidateCredentialID, Generation: 3, ExpiresAt: time.Now().Add(time.Hour)}
	if err := promoteReplacement(root, &j, token, metadata); err != nil {
		t.Fatal(err)
	}
	if j.Phase != "volume_updating" {
		t.Fatal("promotion discarded partial Docker recovery marker")
	}
	j.Phase = "complete"
	if err := saveReplacement(root, j); err != nil {
		t.Fatal(err)
	}
	if err := checkReplacementStart(directory); err != nil {
		t.Fatal("completed replacement blocked restart", err)
	}
}

func TestReplacementRetainsCandidateAndNeverRebasesLegacyPredecessor(t *testing.T) {
	directory, root, key, value := replacementFixture(t)
	before := nativeRetainedFiles(t, directory)
	first, token, err := stageReplacement(root, "https://api.example", value, key)
	if err != nil {
		t.Fatal(err)
	}
	again, same, err := stageReplacement(root, "https://api.example", value, key)
	if err != nil || first != again || token != same {
		t.Fatal("interrupted replacement did not retain its exact candidate", err)
	}
	if first.Intent.ExpectedGeneration != 0 {
		t.Fatal("legacy metadata was invented")
	}
	query := replacementQuery(first)
	if query.Has("expectedGeneration") || strings.Contains(query.Encode(), token) {
		t.Fatal("legacy query invented a generation or exposed the candidate")
	}
	confirmed := exactReplacementGrant(first, 7)
	if err := bindReplacementGrant(&first, confirmed); err != nil {
		t.Fatal(err)
	}
	if first.Intent.ExpectedGeneration != 7 {
		t.Fatal("fresh exact confirmation did not fill the missing generation")
	}
	if err := saveReplacement(root, first); err != nil {
		t.Fatal(err)
	}
	changed := exactReplacementGrant(first, 8)
	if err := bindReplacementGrant(&first, changed); err == nil {
		t.Fatal("known generation was silently rebased")
	}
	for _, alter := range []func(*grant){func(g *grant) { g.OrganisationID = value.DeploymentID }, func(g *grant) { g.Purpose = "initial_setup" }, func(g *grant) { g.Replacement.ExpectedCredentialID = first.Intent.CandidateCredentialID }, func(g *grant) { g.Replacement.ExecutorKeySHA256 = strings.Repeat("b", 64) }, func(g *grant) { g.Replacement.CandidateSHA256 = strings.Repeat("b", 64) }} {
		grant := exactReplacementGrant(first, 7)
		alter(&grant)
		if err := bindReplacementGrant(&first, grant); err == nil {
			t.Fatal("changed confirmation was accepted")
		}
	}
	assertNativeRetainedFiles(t, directory, before)
	different, err := generateDeploymentToken()
	if err != nil {
		t.Fatal(err)
	}
	writeNativeFixture(t, filepath.Join(directory, "deployment-token"), []byte(different))
	if _, _, err := stageReplacement(root, "https://api.example", value, key); err == nil {
		t.Fatal("changed local predecessor was silently adopted")
	}
}

func TestReplacementResumesCommittedPromotionWithoutRestoringOldCredentials(t *testing.T) {
	directory, root, key, value := replacementFixture(t)
	original, _ := readPrivate(root, "deployment-token")
	oldID, _ := tokenIdentity(strings.TrimSpace(string(original)))
	if err := saveCredentialMetadata(root, credentialMetadata{ID: oldID, Generation: 3, ExpiresAt: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	before := nativeRetainedFiles(t, directory)
	journal, token, err := stageReplacement(root, "https://api.example", value, key)
	if err != nil {
		t.Fatal(err)
	}
	if journal.Intent.ExpectedGeneration != 3 {
		t.Fatal("expired predecessor lost its known generation")
	}
	metadata := credentialMetadata{ID: journal.Intent.CandidateCredentialID, Generation: 4, ExpiresAt: time.Now().Add(time.Hour)}
	journal.Credential = &metadata
	journal.Phase = "committed"
	if err := saveReplacement(root, journal); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(privateTestDirectory(t), "untouched")
	writeNativeFixture(t, outside, []byte("private-owner-data"))
	if err := os.Remove(filepath.Join(directory, "credential-metadata.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(directory, "credential-metadata.json")); err != nil {
		t.Fatal(err)
	}
	if err := promoteReplacement(root, &journal, token, metadata); err == nil {
		t.Fatal("unsafe metadata path was overwritten")
	}
	installed, _ := readPrivate(root, "deployment-token")
	if strings.TrimSpace(string(installed)) != token {
		t.Fatal("atomic promotion did not retain the committed candidate")
	}
	untouched, _ := os.ReadFile(outside)
	if string(untouched) != "private-owner-data" {
		t.Fatal("promotion followed an unsafe metadata path")
	}
	resumed, retained, err := stageReplacement(root, "https://api.example", value, key)
	if err != nil || retained != token || resumed.Intent != journal.Intent {
		t.Fatal("partial local promotion changed the candidate", err)
	}
	if err := os.Remove(filepath.Join(directory, "credential-metadata.json")); err != nil {
		t.Fatal(err)
	}
	if err := promoteReplacement(root, &resumed, retained, metadata); err != nil {
		t.Fatal(err)
	}
	delete(before, "deployment-token")
	assertNativeRetainedFiles(t, directory, before)
	if resumed.Phase != "promoted" {
		t.Fatal("resumed promotion was not retained")
	}
}

func TestReplacementTransportRetriesOnlyExactCandidateWithPurposeBoundGrant(t *testing.T) {
	_, root, key, value := replacementFixture(t)
	journal, token, err := stageReplacement(root, "https://api.example", value, key)
	if err != nil {
		t.Fatal(err)
	}
	journal.Intent.ExpectedGeneration = 2
	var requests [][]byte
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 8192))
		if err != nil {
			t.Error(err)
		}
		requests = append(requests, body)
		if r.URL.Path != "/runtime/setup/credential/replacement" || r.Header.Get("Authorization") != "Bearer fixture-grant" || r.Header.Get("X-Organisation-Id") != value.OrganisationID {
			t.Error("replacement authority crossed the wrong transport boundary")
		}
		var fields map[string]string
		if json.Unmarshal(body, &fields) != nil || len(fields) != 1 || fields["token"] != token {
			t.Error("dispatch included authority outside the bound grant")
		}
		if len(requests) == 1 {
			w.WriteHeader(503)
			_, _ = w.Write([]byte("private diagnostic must not be printed"))
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]credentialMetadata{"credential": {ID: journal.Intent.CandidateCredentialID, Generation: 3, ExpiresAt: time.Now().Add(time.Hour)}})
	}))
	defer server.Close()
	client, err := newClient(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	client.grant = exactReplacementGrant(journal, 2)
	client.grant.AccessToken = "fixture-grant"
	if _, err := client.registerReplacement(context.Background(), journal, token); err == nil || strings.Contains(err.Error(), "private diagnostic") {
		t.Fatal("uncertain transport result was treated as confirmed or disclosed its body")
	}
	if _, err := client.registerReplacement(context.Background(), journal, token); err != nil {
		t.Fatal(err)
	}
	if len(requests) != 2 || !bytes.Equal(requests[0], requests[1]) {
		t.Fatal("retry dispatched a different candidate")
	}
	client.grant.Purpose = "initial_setup"
	if _, err := client.registerReplacement(context.Background(), journal, token); err == nil {
		t.Fatal("initial grant dispatched credential replacement")
	}
	if len(requests) != 2 {
		t.Fatal("invalid-purpose request reached the server")
	}
}

func TestReplacementRefusesBusyNativeAndInstallationOwners(t *testing.T) {
	directory, _, _, _ := replacementFixture(t)
	state := filepath.Join(directory, "native-state")
	if err := os.Mkdir(state, 0700); err != nil {
		t.Fatal(err)
	}
	writeNativeFixture(t, filepath.Join(state, "state.json.lock"), nil)
	root, err := os.OpenRoot(state)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lease, err := lockPrivateFile(root, "state.json.lock")
	if err != nil {
		t.Fatal(err)
	}
	if err := nativeStopped(directory); err == nil {
		t.Fatal("running native state owner was ignored")
	}
	lease.Close()
	if err := nativeStopped(directory); err != nil {
		t.Fatal(err)
	}
	owner, err := installationLock(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer owner.Close()
	if other, err := installationLock(directory); err == nil {
		other.Close()
		t.Fatal("concurrent installation command bypassed replacement ownership")
	}
}
