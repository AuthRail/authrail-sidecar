package setup

import (
	"bytes"
	"context"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Persisted inputs must survive loss of their original file, while local state
// and deployment/adapter credentials remain byte-for-byte unchanged.
func TestNativeOptionsRetainPrivateInputsAndState(t *testing.T) {
	directory, key := nativeFixture(t)
	external, previousKey := nativeFixture(t)
	operator := strings.Repeat("separate-operator-", 3)
	operatorPath := filepath.Join(external, "input-token")
	writeNativeFixture(t, operatorPath, []byte(operator+"\n"))
	flags := flag.NewFlagSet("native", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	overrides := addNativeFlags(flags)
	if err := flags.Parse([]string{"--sync-interval", "7s"}); err != nil {
		t.Fatal(err)
	}
	inputs, err := nativeInputs([]string{
		"AUTHRAIL_SYNC_INTERVAL=3s", "AUTHRAIL_OTLP_ENDPOINT=https://collector.example",
		"AUTHRAIL_OPERATOR_TOKEN_FILE=" + operatorPath,
		"AUTHRAIL_EXECUTOR_PUBLIC_KEY_FILE=" + filepath.Join(directory, "executor-public.pem"),
		"AUTHRAIL_PREVIOUS_EXECUTOR_PUBLIC_KEY_FILE=" + filepath.Join(external, "executor-public.pem"),
		"AUTHRAIL_STATE_FILE=not-the-owned-state", "AUTHRAIL_SETUP_API_URL=https://api.example",
	}, overrides)
	if err != nil {
		t.Fatal(err)
	}
	before := nativeRetainedFiles(t, directory)
	options, err := prepareNativeOptions(directory, key, inputs, false)
	if err != nil {
		t.Fatal(err)
	}
	if options.SyncInterval != "7s" || options.OTLPEndpoint != "https://collector.example" {
		t.Fatal("explicit options were not retained")
	}
	stored, err := os.ReadFile(filepath.Join(directory, "native-options.json"))
	if err != nil || bytes.Contains(stored, []byte(operator)) || bytes.Contains(stored, []byte(external)) {
		t.Fatal("options contain a secret or depend on the external files")
	}
	for _, path := range []string{operatorPath, filepath.Join(external, "executor-public.pem")} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	loaded, err := prepareNativeOptions(directory, key, nil, false)
	if err != nil || loaded != options {
		t.Fatal("restart lost the saved native configuration", err)
	}
	environment, err := nativeEnvironment(directory, loaded)
	if err != nil || !has(environment, "AUTHRAIL_OPERATOR_TOKEN="+operator) || !has(environment, "AUTHRAIL_SYNC_INTERVAL=7s") || !has(environment, "AUTHRAIL_OTLP_ENDPOINT=https://collector.example") {
		t.Fatal("native launch omitted saved operational options", err)
	}
	previousPath := filepath.Join(directory, options.PreviousExecutorKeyFile)
	if !has(environment, "AUTHRAIL_PREVIOUS_EXECUTOR_PUBLIC_KEY_FILE="+previousPath) {
		t.Fatal("native launch omitted the retained previous key")
	}
	previous, err := os.ReadFile(previousPath)
	if err != nil {
		t.Fatal(err)
	}
	fingerprint, err := publicFingerprint(previous)
	if err != nil || fingerprint != previousKey.Fingerprint {
		t.Fatal("the retained previous public key changed")
	}
	for _, name := range []string{"native-options.json", options.OperatorTokenFile, options.PreviousExecutorKeyFile} {
		info, err := os.Lstat(filepath.Join(directory, name))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm() != 0600 {
			t.Fatal("native configuration was not saved privately")
		}
	}
	assertNativeRetainedFiles(t, directory, before)
}

func TestNativeConfigurationRequiresExplicitUpdateAndPreservesPriorOptions(t *testing.T) {
	directory, key := nativeFixture(t)
	first, err := prepareNativeOptions(directory, key, map[string]string{"AUTHRAIL_SYNC_INTERVAL": "2s", "AUTHRAIL_OTLP_ENDPOINT": "https://collector.example"}, false)
	if err != nil {
		t.Fatal(err)
	}
	before := nativeRetainedFiles(t, directory)
	config, _ := os.ReadFile(filepath.Join(directory, "native-options.json"))
	if _, err := prepareNativeOptions(directory, key, map[string]string{"AUTHRAIL_SYNC_INTERVAL": "9s"}, false); err == nil {
		t.Fatal("run silently changed saved options")
	}
	still, _ := os.ReadFile(filepath.Join(directory, "native-options.json"))
	if !bytes.Equal(still, config) {
		t.Fatal("rejected configuration changed the saved settings")
	}
	updated, err := prepareNativeOptions(directory, key, map[string]string{"AUTHRAIL_SYNC_INTERVAL": "9s"}, true)
	if err != nil || updated.OTLPEndpoint != first.OTLPEndpoint || updated.SyncInterval != "9s" {
		t.Fatal("explicit update discarded an unrelated saved option", err)
	}
	cleared, err := prepareNativeOptions(directory, key, map[string]string{"AUTHRAIL_OTLP_ENDPOINT": ""}, true)
	if err != nil || cleared.OTLPEndpoint != "" || cleared.SyncInterval != "9s" {
		t.Fatal("explicit clear changed unrelated configuration", err)
	}
	assertNativeRetainedFiles(t, directory, before)
}

func TestNativeOptionsRejectUnsupportedAndInsecureInputs(t *testing.T) {
	for _, environment := range [][]string{
		{"AUTHRAIL_HTTP_TIMEOUT=30s"}, {"AUTHRAIL_TLS_INSECURE=true"}, {"AUTHRAIL_OTLP_TIMEOUT=5s"},
		{"AUTHRAIL_OPERATOR_TOKEN=" + strings.Repeat("do-not-print", 4)},
		{"AUTHRAIL_SYNC_INTERVAL=0s"}, {"AUTHRAIL_SYNC_INTERVAL=invalid"},
		{"AUTHRAIL_OTLP_ENDPOINT=http://collector.example"}, {"AUTHRAIL_OTLP_ENDPOINT=https://user:secret@collector.example"},
		{"AUTHRAIL_OTLP_ENDPOINT=https://collector.example?secret=value"},
	} {
		_, err := nativeInputs(environment, nil)
		if err == nil {
			t.Fatal("unsupported or insecure native option was ignored")
		}
		if strings.Contains(err.Error(), "do-not-print") || strings.Contains(err.Error(), "user:secret") {
			t.Fatal("rejected options exposed secret input")
		}
	}
	if _, err := nativeInputs([]string{"AUTHRAIL_OTLP_ENDPOINT=http://127.0.0.1:4318", "AUTHRAIL_SYNC_INTERVAL=1s"}, nil); err != nil {
		t.Fatal("loopback development Collector was rejected", err)
	}
}

func TestNativeOptionsRejectUnsafeFilesAndKeyReplacement(t *testing.T) {
	directory, key := nativeFixture(t)
	external, _ := nativeFixture(t)
	operatorPath := filepath.Join(external, "operator-input")
	writeNativeFixture(t, operatorPath, []byte(strings.Repeat("operator-only", 4)))
	link := filepath.Join(external, "linked-token")
	if err := os.Symlink(operatorPath, link); err != nil {
		t.Fatal(err)
	}
	adapter, _ := os.ReadFile(filepath.Join(directory, "adapter-token"))
	duplicate := filepath.Join(external, "duplicate-token")
	writeNativeFixture(t, duplicate, adapter)
	for _, input := range []map[string]string{
		{"AUTHRAIL_EXECUTOR_PUBLIC_KEY_FILE": filepath.Join(external, "executor-public.pem")},
		{"AUTHRAIL_OPERATOR_TOKEN_FILE": link}, {"AUTHRAIL_OPERATOR_TOKEN_FILE": duplicate},
	} {
		if _, err := prepareNativeOptions(directory, key, input, true); err == nil {
			t.Fatal("unsafe native input was accepted")
		}
	}
	if err := os.Chmod(operatorPath, 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareNativeOptions(directory, key, map[string]string{"AUTHRAIL_OPERATOR_TOKEN_FILE": operatorPath}, true); err == nil {
		t.Fatal("a readable operator secret was accepted")
	}
	if _, err := os.Stat(filepath.Join(directory, "native-options.json")); !os.IsNotExist(err) {
		t.Fatal("rejected input created native configuration")
	}
}

func TestNativeOptionsRefuseCorruptionAndDockerStorage(t *testing.T) {
	for _, data := range []string{`{}`, `{"formatVersion":2}`, `{"formatVersion":1,"executorKeySha256":"wrong"}`, `{"formatVersion":1} {}`} {
		directory, key := nativeFixture(t)
		writeNativeFixture(t, filepath.Join(directory, "native-options.json"), []byte(data))
		if _, err := prepareNativeOptions(directory, key, nil, true); err == nil {
			t.Fatal("corrupt native options were silently replaced")
		}
		actual, _ := os.ReadFile(filepath.Join(directory, "native-options.json"))
		if string(actual) != data {
			t.Fatal("corrupt saved options were overwritten")
		}
	}
	directory, key := nativeFixture(t)
	writeNativeFixture(t, filepath.Join(directory, "docker-installation"), []byte("retained-owner-and-image\n"))
	if _, err := prepareNativeOptions(directory, key, nil, true); err == nil {
		t.Fatal("native options changed an existing Docker installation")
	}
}

func TestNativeConfigurationRejectsConcurrentWriter(t *testing.T) {
	directory, key := nativeFixture(t)
	root, err := privateRoot(directory)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	lock, err := lockNativeOptions(root)
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	before := nativeRetainedFiles(t, directory)
	if _, err := prepareNativeOptions(directory, key, map[string]string{"AUTHRAIL_SYNC_INTERVAL": "2s"}, true); err == nil {
		t.Fatal("a concurrent configuration command bypassed installation ownership")
	}
	if _, err := os.Stat(filepath.Join(directory, "native-options.json")); !os.IsNotExist(err) {
		t.Fatal("a concurrent writer changed native configuration")
	}
	assertNativeRetainedFiles(t, directory, before)
}

func TestNativeConfigureCommandPreservesConnectionWithoutStartingRuntime(t *testing.T) {
	// Exercise the real offline CLI action with only fixture-owned environment.
	for _, entry := range os.Environ() {
		name, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "AUTHRAIL_") {
			t.Setenv(name, value)
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	directory, key := nativeFixture(t)
	if err := os.Remove(filepath.Join(directory, "connection.json")); err != nil {
		t.Fatal(err)
	}
	connection := connection{OrganisationID: "11111111-1111-4111-8111-111111111111", DeploymentID: "22222222-2222-4222-8222-222222222222", TrustedPins: []string{strings.Repeat("a", 64)}}
	if err := saveConnection(directory, "https://setup-fixture.invalid", connection, key.Fingerprint); err != nil {
		t.Fatal(err)
	}
	before := nativeRetainedFiles(t, directory)
	var output bytes.Buffer
	if err := Installation(context.Background(), []string{"configure", "--directory", directory, "--sync-interval", "4s", "--otlp-endpoint", "https://collector.example"}, &output); err != nil {
		t.Fatal(err)
	}
	options, err := prepareNativeOptions(directory, key, nil, false)
	if err != nil || options.SyncInterval != "4s" || options.OTLPEndpoint != "https://collector.example" {
		t.Fatal("configure did not save the native options", err)
	}
	if _, err := os.Stat(filepath.Join(directory, "native-state")); !os.IsNotExist(err) {
		t.Fatal("configuration created Runtime state instead of remaining offline")
	}
	if _, err := os.Stat(filepath.Join(directory, "native-installation")); !os.IsNotExist(err) {
		t.Fatal("configuration installed a native process")
	}
	if err := Installation(context.Background(), []string{"configure", "--directory", directory, "--listen", "127.0.0.1:9000"}, &output); err == nil {
		t.Fatal("configuration silently ignored an unsupported listener setting")
	}
	assertNativeRetainedFiles(t, directory, before)
}

func nativeFixture(t *testing.T) (string, applicationKey) {
	t.Helper()
	directory := privateTestDirectory(t)
	key, err := prepareKey(directory)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareCredentials(directory); err != nil {
		t.Fatal(err)
	}
	writeNativeFixture(t, filepath.Join(directory, "connection.json"), []byte("retained-connection"))
	writeNativeFixture(t, filepath.Join(directory, "state.json"), []byte("retained-floor-and-bundle"))
	writeNativeFixture(t, filepath.Join(directory, "state.json.observations"), []byte("queued-unknown-effects"))
	return directory, key
}

func writeNativeFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
}

func nativeRetainedFiles(t *testing.T, directory string) map[string][]byte {
	t.Helper()
	values := make(map[string][]byte)
	for _, name := range []string{"deployment-token", "adapter-token", "executor-private.pem", "executor-public.pem", "connection.json", "state.json", "state.json.observations"} {
		data, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil {
			t.Fatal(err)
		}
		values[name] = data
	}
	return values
}

func assertNativeRetainedFiles(t *testing.T, directory string, expected map[string][]byte) {
	t.Helper()
	for name, before := range expected {
		after, err := os.ReadFile(filepath.Join(directory, name))
		if err != nil || !bytes.Equal(before, after) {
			t.Fatalf("native configuration changed retained file %s", name)
		}
	}
}
