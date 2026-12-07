package sidecar

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestDeploymentConnectionResolvesIdentityAndRetainsPrivateTrust(t *testing.T) {
	var calls atomic.Int64
	pins := []string{strings.Repeat("a", 64)}
	deployment := deploymentID
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/runtime/deployment/connection" || r.Header.Get("Authorization") != "Bearer secret-for-this-deployment" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"deployment":         map[string]string{"organisationId": organisationID, "deploymentId": deployment},
			"trustedSigningKeys": []map[string]string{{"sha256": pins[0]}},
		})
	}))
	options := Options{ControlPlaneURL: server.URL, Token: "secret-for-this-deployment",
		StateFile: filepath.Join(t.TempDir(), "private", "state.json")}
	resolved, err := ResolveDeploymentConnection(context.Background(), options)
	if err != nil {
		t.Fatal(err)
	}
	if resolved.OrganisationID != organisationID || resolved.DeploymentID != deploymentID || len(resolved.TrustedPins) != 1 {
		t.Fatal("identity was not resolved")
	}
	path := options.StateFile + ".connection.json"
	encoded, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), options.Token) {
		t.Fatal("credential was persisted")
	}
	if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0600 {
		t.Fatal("connection file must be private")
	}
	if err := saveState(options.StateFile, diskState{FormatVersion: 1, OrganisationID: organisationID, DeploymentID: deploymentID, Floor: 42}); err != nil {
		t.Fatal(err)
	}
	changedOrigin := options
	changedOrigin.ControlPlaneURL = "https://different-api.example.com"
	if _, err := ResolveDeploymentConnection(context.Background(), changedOrigin); err == nil {
		t.Fatal("retained connection accepted another API origin")
	}
	server.Close()
	cached, err := ResolveDeploymentConnection(context.Background(), options)
	if err != nil || cached.DeploymentID != deploymentID || calls.Load() != 1 {
		t.Fatalf("offline restart failed: %v", err)
	}
	synchronizer, err := NewSynchronizer(cached)
	if err != nil || synchronizer.Snapshot().Sequence != 42 {
		t.Fatalf("restart lost sequence floor: %v", err)
	}
}

func TestDeploymentConnectionReplacementCannotRebindOrRepinState(t *testing.T) {
	key := strings.Repeat("a", 64)
	deployment := deploymentID
	var requests atomic.Int64
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"deployment": map[string]string{"organisationId": organisationID, "deploymentId": deployment},
			"trustedSigningKeys": []map[string]string{{"sha256": key}}})
	}))
	defer server.Close()
	options := Options{ControlPlaneURL: server.URL, Token: "first-credential", StateFile: filepath.Join(t.TempDir(), "private", "state.json")}
	if _, err := ResolveDeploymentConnection(context.Background(), options); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(options.StateFile + ".connection.json")
	options.Token = "replacement-credential"
	deployment = itemID
	if _, err := ResolveDeploymentConnection(context.Background(), options); err == nil {
		t.Fatal("credential rebound retained deployment")
	}
	deployment = deploymentID
	key = strings.Repeat("b", 64)
	if _, err := ResolveDeploymentConnection(context.Background(), options); err == nil {
		t.Fatal("replacement silently changed signing trust")
	}
	after, _ := os.ReadFile(options.StateFile + ".connection.json")
	if string(before) != string(after) {
		t.Fatal("failed replacement altered saved trust")
	}
	// A deliberate operator-supplied pin can admit a reviewed signing rotation.
	options.TrustedPins = map[string]struct{}{key: {}}
	if _, err := ResolveDeploymentConnection(context.Background(), options); err != nil {
		t.Fatal(err)
	}
	if requests.Load() != 4 {
		t.Fatal("replacement was not authenticated")
	}
}

func TestDeploymentConnectionRejectsRedirectsAndMalformedResponses(t *testing.T) {
	var leaked atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Store(true) }))
	defer target.Close()
	tests := []struct {
		name, body string
		status     int
	}{
		{"redirect", "", http.StatusTemporaryRedirect},
		{"trailing JSON", `{"deployment":{}} {}`, http.StatusOK},
		{"invalid identity", `{"deployment":{"organisationId":"bad","deploymentId":"bad"},"trustedSigningKeys":[{"sha256":"` + strings.Repeat("a", 64) + `"}]}`, http.StatusOK},
		{"unbounded", strings.Repeat("x", maximumConnectionBytes+1), http.StatusOK},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if test.status != http.StatusOK {
					w.Header().Set("Location", target.URL)
				}
				w.WriteHeader(test.status)
				_, _ = w.Write([]byte(test.body))
			}))
			defer server.Close()
			options := Options{ControlPlaneURL: server.URL, Token: "credential", StateFile: filepath.Join(t.TempDir(), "private", "state.json")}
			if _, err := ResolveDeploymentConnection(context.Background(), options); err == nil {
				t.Fatal("unsafe connection accepted")
			}
			if _, err := os.Stat(options.StateFile + ".connection.json"); !os.IsNotExist(err) {
				t.Fatal("invalid connection was saved")
			}
		})
	}
	if leaked.Load() {
		t.Fatal("deployment credential followed a redirect")
	}
}

func TestDeploymentConnectionRetainsExistingStateAndRejectsCorruptCache(t *testing.T) {
	options := Options{ControlPlaneURL: "https://api.example.com", Token: "credential", StateFile: filepath.Join(t.TempDir(), "private", "state.json")}
	if err := os.MkdirAll(filepath.Dir(options.StateFile), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(options.StateFile+".connection.json", []byte(`{broken`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveDeploymentConnection(context.Background(), options); err == nil {
		t.Fatal("corrupt bootstrap silently reset")
	}
	if err := os.Remove(options.StateFile + ".connection.json"); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"deployment": map[string]string{"organisationId": organisationID, "deploymentId": deploymentID}, "trustedSigningKeys": []map[string]string{{"sha256": strings.Repeat("a", 64)}}})
	}))
	defer server.Close()
	options.ControlPlaneURL = server.URL
	if err := saveState(options.StateFile, diskState{FormatVersion: 1, OrganisationID: organisationID, DeploymentID: itemID, Floor: 12}); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveDeploymentConnection(context.Background(), options); err == nil {
		t.Fatal("existing state rebound to new deployment")
	}
	retained, err := loadState(options.StateFile, organisationID, itemID)
	if err != nil || retained.Floor != 12 {
		t.Fatal("old deployment state was altered")
	}
}
