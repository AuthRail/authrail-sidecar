package sidecar

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"
)

const maximumConnectionBytes = 16 * 1024

type deploymentConnection struct {
	FormatVersion  int      `json:"formatVersion"`
	APIOrigin      string   `json:"apiOrigin"`
	OrganisationID string   `json:"organisationId"`
	DeploymentID   string   `json:"deploymentId"`
	TrustedPins    []string `json:"trustedPins"`
	CredentialHash string   `json:"credentialHash"`
}

type deploymentConnectionResponse struct {
	Deployment struct {
		OrganisationID string `json:"organisationId"`
		DeploymentID   string `json:"deploymentId"`
	} `json:"deployment"`
	TrustedSigningKeys []struct {
		SHA256 string `json:"sha256"`
	} `json:"trustedSigningKeys"`
}

// ResolveDeploymentConnection provisions identity and trust from the configured
// API's authenticated TLS connection. Cached trust never comes from a Rail bundle.
// The caller must hold the runtime state lock through resolution and execution.
func ResolveDeploymentConnection(ctx context.Context, options Options) (Options, error) {
	base, err := url.Parse(options.ControlPlaneURL)
	if err != nil || base.Host == "" || base.User != nil || base.RawQuery != "" ||
		base.Fragment != "" || base.Path != "" ||
		(base.Scheme != "https" && !(base.Scheme == "http" && loopbackHost(base.Hostname()))) {
		return options, errors.New("control plane URL must be HTTPS or loopback HTTP without a path")
	}
	if options.Token == "" || options.StateFile == "" {
		return options, errors.New("deployment credential and private state path are required")
	}
	if len(options.TrustedPins) > 16 {
		return options, errors.New("at most sixteen trusted signing keys are supported")
	}
	origin := base.String()
	hash := sha256.Sum256([]byte(options.Token))
	credentialHash := hex.EncodeToString(hash[:])
	path := options.StateFile + ".connection.json"
	saved, exists, err := loadDeploymentConnection(path)
	if err != nil {
		return options, err
	}
	if exists {
		if saved.APIOrigin != origin || !matchesIdentity(options, saved.OrganisationID, saved.DeploymentID) {
			return options, errors.New("saved connection belongs to a different API or deployment")
		}
		// An unchanged credential can restart offline using its original trust. A new
		// credential or explicitly changed pins must be checked against the live API.
		if saved.CredentialHash == credentialHash &&
			(len(options.TrustedPins) == 0 || samePins(options.TrustedPins, saved.TrustedPins)) {
			options.OrganisationID, options.DeploymentID = saved.OrganisationID, saved.DeploymentID
			options.TrustedPins = pinSet(saved.TrustedPins)
			return options, nil
		}
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if options.Client != nil {
		copy := *options.Client
		client = &copy
	}
	if client.Timeout <= 0 || client.Timeout > 10*time.Second {
		client.Timeout = 10 * time.Second
	}
	client.CheckRedirect = func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, origin+"/runtime/deployment/connection", nil)
	if err != nil {
		return options, errors.New("deployment connection request is invalid")
	}
	request.Header.Set("Authorization", "Bearer "+options.Token)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return options, errors.New("deployment connection could not be verified")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return options, errors.New("deployment connection was not authorised or is unavailable")
	}
	var resolved deploymentConnectionResponse
	if err := decodeControlPlaneResponse(response.Body, maximumConnectionBytes, &resolved); err != nil {
		return options, errors.New("deployment connection response is invalid")
	}
	if !uuidPattern.MatchString(resolved.Deployment.OrganisationID) ||
		!uuidPattern.MatchString(resolved.Deployment.DeploymentID) ||
		!matchesIdentity(options, resolved.Deployment.OrganisationID, resolved.Deployment.DeploymentID) ||
		(exists && (saved.OrganisationID != resolved.Deployment.OrganisationID || saved.DeploymentID != resolved.Deployment.DeploymentID)) {
		return options, errors.New("deployment connection identity does not match retained state")
	}
	if len(resolved.TrustedSigningKeys) == 0 || len(resolved.TrustedSigningKeys) > 16 {
		return options, errors.New("deployment connection signing keys are invalid")
	}
	remotePins := make(map[string]struct{}, len(resolved.TrustedSigningKeys))
	for _, key := range resolved.TrustedSigningKeys {
		if !validConnectionHash(key.SHA256) {
			return options, errors.New("deployment connection signing keys are invalid")
		}
		remotePins[key.SHA256] = struct{}{}
	}
	pins := options.TrustedPins
	if len(pins) == 0 {
		pins = remotePins
		if exists {
			pins = pinSet(saved.TrustedPins)
		}
	}
	matched := false
	for pin := range pins {
		if !validConnectionHash(pin) {
			return options, errors.New("trusted signing key is invalid")
		}
		if _, ok := remotePins[pin]; ok {
			matched = true
		}
	}
	if !matched {
		return options, errors.New("deployment connection does not match trusted signing keys")
	}
	options.OrganisationID, options.DeploymentID = resolved.Deployment.OrganisationID, resolved.Deployment.DeploymentID
	options.TrustedPins = pins
	// Never bind another identity or reset the floor when adopting pre-existing
	// runtime state. NewSynchronizer also verifies its cached signed configuration.
	if _, err := loadState(options.StateFile, options.OrganisationID, options.DeploymentID); err != nil {
		return options, err
	}
	connection := deploymentConnection{FormatVersion: 1, APIOrigin: origin,
		OrganisationID: options.OrganisationID, DeploymentID: options.DeploymentID,
		TrustedPins: sortedPins(pins), CredentialHash: credentialHash}
	if err := savePrivateJSON(path, connection, maximumConnectionBytes); err != nil {
		return options, err
	}
	return options, nil
}

func loadDeploymentConnection(path string) (deploymentConnection, bool, error) {
	var result deploymentConnection
	info, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return result, false, nil
	}
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return result, false, errors.New("saved deployment connection must be a private regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return result, false, errors.New("saved deployment connection cannot be read")
	}
	defer file.Close()
	encoded, err := io.ReadAll(io.LimitReader(file, maximumConnectionBytes+1))
	if err != nil || len(encoded) > maximumConnectionBytes || json.Unmarshal(encoded, &result) != nil ||
		result.FormatVersion != 1 || !uuidPattern.MatchString(result.OrganisationID) ||
		!uuidPattern.MatchString(result.DeploymentID) || !validConnectionHash(result.CredentialHash) ||
		len(result.TrustedPins) == 0 || len(result.TrustedPins) > 16 {
		return result, false, errors.New("saved deployment connection is invalid")
	}
	for _, pin := range result.TrustedPins {
		if !validConnectionHash(pin) {
			return result, false, errors.New("saved deployment connection is invalid")
		}
	}
	return result, true, nil
}

func matchesIdentity(options Options, organisationID, deploymentID string) bool {
	return (options.OrganisationID == "" || options.OrganisationID == organisationID) &&
		(options.DeploymentID == "" || options.DeploymentID == deploymentID)
}
func validConnectionHash(hash string) bool {
	return len(hash) == 64 && strings.Trim(hash, "0123456789abcdef") == ""
}
func pinSet(pins []string) map[string]struct{} {
	result := make(map[string]struct{}, len(pins))
	for _, pin := range pins {
		result[pin] = struct{}{}
	}
	return result
}
func sortedPins(pins map[string]struct{}) []string {
	result := make([]string, 0, len(pins))
	for pin := range pins {
		result = append(result, pin)
	}
	sort.Strings(result)
	return result
}
func samePins(pins map[string]struct{}, saved []string) bool {
	if len(pins) != len(saved) {
		return false
	}
	for _, pin := range saved {
		if _, ok := pins[pin]; !ok {
			return false
		}
	}
	return true
}
