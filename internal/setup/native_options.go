package setup

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// Native options contain only installation-owned file references, never secrets.
type nativeOptions struct {
	FormatVersion           int    `json:"formatVersion"`
	ExecutorKeySHA256       string `json:"executorKeySha256"`
	SyncInterval            string `json:"syncInterval,omitempty"`
	OTLPEndpoint            string `json:"otlpEndpoint,omitempty"`
	OperatorTokenFile       string `json:"operatorTokenFile,omitempty"`
	PreviousExecutorKeyFile string `json:"previousExecutorPublicKeyFile,omitempty"`
}

var nativeFlags = map[string]string{
	"sync-interval":                     "AUTHRAIL_SYNC_INTERVAL",
	"otlp-endpoint":                     "AUTHRAIL_OTLP_ENDPOINT",
	"operator-token-file":               "AUTHRAIL_OPERATOR_TOKEN_FILE",
	"executor-public-key-file":          "AUTHRAIL_EXECUTOR_PUBLIC_KEY_FILE",
	"previous-executor-public-key-file": "AUTHRAIL_PREVIOUS_EXECUTOR_PUBLIC_KEY_FILE",
}

func addNativeFlags(flags *flag.FlagSet) map[string]string {
	values := make(map[string]string)
	for name, variable := range nativeFlags {
		flags.Func(name, "native installation option; use a private file for tokens/keys (empty clears the optional setting)", func(value string) error {
			values[variable] = value
			return nil
		})
	}
	return values
}

func nativeInputs(environment []string, flags map[string]string) (map[string]string, error) {
	values := make(map[string]string)
	supported := make(map[string]bool)
	for _, name := range nativeFlags {
		supported[name] = true
	}
	for _, entry := range environment {
		name, value, _ := strings.Cut(entry, "=")
		if !strings.HasPrefix(name, "AUTHRAIL_") {
			continue
		}
		if supported[name] {
			values[name] = value
			continue
		}
		switch name {
		case "AUTHRAIL_API_URL", "AUTHRAIL_SETUP_API_URL", "AUTHRAIL_CONTROL_PLANE_URL", "AUTHRAIL_ORGANISATION_ID", "AUTHRAIL_DEPLOYMENT_ID", "AUTHRAIL_TRUSTED_KEY_SHA256", "AUTHRAIL_DEPLOYMENT_TOKEN", "AUTHRAIL_ADAPTER_TOKEN", "AUTHRAIL_STATE_FILE", "AUTHRAIL_HEALTH_ADDR":
			// Guided installation owns these values; API helper variables are used by setup's --api-url.
		case "AUTHRAIL_OPERATOR_TOKEN":
			return nil, errors.New("native installation requires AUTHRAIL_OPERATOR_TOKEN_FILE or --operator-token-file; do not pass an operator secret as an argument")
		default:
			return nil, errors.New("unsupported AUTHRAIL_* native option; use the documented installation options instead of relying on inherited Runtime configuration")
		}
	}
	for name, value := range flags {
		values[name] = value
	}
	if value := values["AUTHRAIL_SYNC_INTERVAL"]; value != "" {
		duration, err := time.ParseDuration(value)
		if err != nil || duration < time.Second {
			return nil, errors.New("native sync interval must be a duration of at least one second")
		}
	}
	if value := values["AUTHRAIL_OTLP_ENDPOINT"]; value != "" {
		endpoint, err := url.Parse(value)
		if err != nil || !safeURL(endpoint) || endpoint.Path != "" {
			return nil, errors.New("native OTLP endpoint must be an HTTPS Collector base URL; HTTP is allowed only on loopback")
		}
	}
	return values, nil
}

func privateInput(path string) ([]byte, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return nil, errors.New("cannot identify the native option file")
	}
	directory := filepath.Dir(absolute)
	info, err := os.Lstat(directory)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("native token/key inputs must be in a private directory")
	}
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, errors.New("cannot open the private native option file")
	}
	defer root.Close()
	data, err := readPrivate(root, filepath.Base(absolute))
	if err != nil {
		return nil, errors.New("native token/key inputs must be bounded private regular files, not symlinks")
	}
	return data, nil
}

func publicFingerprint(data []byte) (string, error) {
	block, rest := pem.Decode(data)
	if block == nil || block.Type != "PUBLIC KEY" || len(rest) != 0 {
		return "", errors.New("native public keys must contain one Ed25519 public PEM key")
	}
	value, err := x509.ParsePKIXPublicKey(block.Bytes)
	key, ok := value.(ed25519.PublicKey)
	if err != nil || !ok || len(key) != ed25519.PublicKeySize {
		return "", errors.New("native public keys must be Ed25519")
	}
	return fmt.Sprintf("%x", sha256.Sum256(key)), nil
}

var ownedOperatorFile = regexp.MustCompile(`^operator-[0-9a-f]{64}\.token$`)
var ownedPreviousFile = regexp.MustCompile(`^executor-previous-[0-9a-f]{64}\.pem$`)

// Save immutable private inputs first, then atomically change the options pointer.
// Interrupted configuration cannot damage the credentials used by the prior process.
func prepareNativeOptions(directory string, key applicationKey, inputs map[string]string, replace bool) (nativeOptions, error) {
	root, err := privateRoot(directory)
	if err != nil {
		return nativeOptions{}, err
	}
	defer root.Close()
	lock, err := lockNativeOptions(root)
	if err != nil {
		return nativeOptions{}, err
	}
	defer lock.Close()
	if _, err := root.Lstat("docker-installation"); !errors.Is(err, os.ErrNotExist) {
		return nativeOptions{}, errors.New("native options cannot change a retained Docker installation")
	}
	if kind, err := readPrivate(root, "installation-kind"); err == nil && string(kind) != "native\n" {
		return nativeOptions{}, errors.New("native options cannot change a Docker installation")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nativeOptions{}, err
	}
	options := nativeOptions{FormatVersion: 1, ExecutorKeySHA256: key.Fingerprint}
	previous, readErr := readPrivate(root, "native-options.json")
	if readErr == nil {
		options = nativeOptions{}
		decoder := json.NewDecoder(bytes.NewReader(previous))
		decoder.DisallowUnknownFields()
		var trailing json.RawMessage
		if decoder.Decode(&options) != nil || decoder.Decode(&trailing) != io.EOF || options.FormatVersion != 1 || options.ExecutorKeySHA256 != key.Fingerprint {
			return nativeOptions{}, errors.New("saved native options are invalid or belong to a different application key")
		}
	} else if !errors.Is(readErr, os.ErrNotExist) {
		return nativeOptions{}, readErr
	}
	files := make(map[string][]byte)
	for name, value := range inputs {
		switch name {
		case "AUTHRAIL_SYNC_INTERVAL":
			options.SyncInterval = value
		case "AUTHRAIL_OTLP_ENDPOINT":
			options.OTLPEndpoint = value
		case "AUTHRAIL_EXECUTOR_PUBLIC_KEY_FILE":
			if value == "" {
				continue
			}
			data, err := privateInput(value)
			if err != nil {
				return nativeOptions{}, err
			}
			fingerprint, err := publicFingerprint(data)
			if err != nil || fingerprint != key.Fingerprint {
				return nativeOptions{}, errors.New("native current public key must match the retained application's key; key replacement is a separate authorised operation")
			}
		case "AUTHRAIL_OPERATOR_TOKEN_FILE", "AUTHRAIL_PREVIOUS_EXECUTOR_PUBLIC_KEY_FILE":
			if value == "" {
				if name == "AUTHRAIL_OPERATOR_TOKEN_FILE" {
					options.OperatorTokenFile = ""
				} else {
					options.PreviousExecutorKeyFile = ""
				}
				continue
			}
			data, err := privateInput(value)
			if err != nil {
				return nativeOptions{}, err
			}
			if name == "AUTHRAIL_OPERATOR_TOKEN_FILE" {
				data = bytes.TrimRight(data, "\r\n")
				options.OperatorTokenFile = fmt.Sprintf("operator-%x.token", sha256.Sum256(data))
				files[options.OperatorTokenFile] = data
			} else {
				fingerprint, err := publicFingerprint(data)
				if err != nil || fingerprint == key.Fingerprint {
					return nativeOptions{}, errors.New("native previous public key must be a distinct Ed25519 public key")
				}
				options.PreviousExecutorKeyFile = "executor-previous-" + fingerprint + ".pem"
				files[options.PreviousExecutorKeyFile] = data
			}
		default:
			return nativeOptions{}, errors.New("unsupported native installation option")
		}
	}
	if _, err := nativeInputs(nil, map[string]string{"AUTHRAIL_SYNC_INTERVAL": options.SyncInterval, "AUTHRAIL_OTLP_ENDPOINT": options.OTLPEndpoint}); err != nil {
		return nativeOptions{}, err
	}
	read := func(name string) ([]byte, error) {
		if value, ok := files[name]; ok {
			return value, nil
		}
		return readPrivate(root, name)
	}
	if options.OperatorTokenFile != "" {
		if !ownedOperatorFile.MatchString(options.OperatorTokenFile) {
			return nativeOptions{}, errors.New("saved native operator file is invalid")
		}
		value, err := read(options.OperatorTokenFile)
		if err != nil || len(value) < 32 || strings.ContainsAny(string(value), " \r\n\t") || fmt.Sprintf("operator-%x.token", sha256.Sum256(value)) != options.OperatorTokenFile {
			return nativeOptions{}, errors.New("native operator token must be a separate private token of at least 32 characters")
		}
		for _, character := range value {
			if character <= 32 || character == 127 {
				return nativeOptions{}, errors.New("native operator token cannot contain whitespace or control characters")
			}
		}
		for _, name := range []string{"deployment-token", "adapter-token"} {
			other, err := readPrivate(root, name)
			if err != nil || string(value) == strings.TrimSpace(string(other)) {
				return nativeOptions{}, errors.New("native operator token must differ from the saved deployment and adapter credentials")
			}
		}
	}
	if options.PreviousExecutorKeyFile != "" {
		if !ownedPreviousFile.MatchString(options.PreviousExecutorKeyFile) {
			return nativeOptions{}, errors.New("saved native previous-key file is invalid")
		}
		data, err := read(options.PreviousExecutorKeyFile)
		if err != nil {
			return nativeOptions{}, err
		}
		fingerprint, err := publicFingerprint(data)
		if err != nil || "executor-previous-"+fingerprint+".pem" != options.PreviousExecutorKeyFile || fingerprint == key.Fingerprint {
			return nativeOptions{}, errors.New("saved native previous key changed")
		}
	}
	data, err := json.MarshalIndent(options, "", "  ")
	if err != nil {
		return nativeOptions{}, errors.New("cannot encode native options")
	}
	data = append(data, '\n')
	if len(data) > 8192 {
		return nativeOptions{}, errors.New("native options exceed the private configuration size limit")
	}
	if readErr == nil && !bytes.Equal(previous, data) && !replace {
		return nativeOptions{}, errors.New("native options changed; use installation configure to review and save them before restarting")
	}
	for name, content := range files {
		stored, err := readPrivate(root, name)
		if errors.Is(err, os.ErrNotExist) {
			if err := createPrivate(root, name, content); err != nil {
				return nativeOptions{}, err
			}
		} else if err != nil || !bytes.Equal(stored, content) {
			return nativeOptions{}, errors.New("saved native option input changed; no existing private file was replaced")
		}
	}
	if errors.Is(readErr, os.ErrNotExist) {
		return options, createPrivate(root, "native-options.json", data)
	}
	if bytes.Equal(previous, data) {
		return options, nil
	}
	name := ".native-options-" + randomValue()
	if err := createPrivate(root, name, data); err != nil {
		return nativeOptions{}, err
	}
	defer root.Remove(name)
	if err := root.Rename(name, "native-options.json"); err != nil {
		return nativeOptions{}, errors.New("cannot atomically save native options")
	}
	dir, err := root.Open(".")
	if err != nil {
		return nativeOptions{}, err
	}
	defer dir.Close()
	return options, dir.Sync()
}

func nativeEnvironment(directory string, options nativeOptions) ([]string, error) {
	environment := []string{}
	if options.SyncInterval != "" {
		environment = append(environment, "AUTHRAIL_SYNC_INTERVAL="+options.SyncInterval)
	}
	if options.OTLPEndpoint != "" {
		environment = append(environment, "AUTHRAIL_OTLP_ENDPOINT="+options.OTLPEndpoint)
	}
	if options.PreviousExecutorKeyFile != "" {
		environment = append(environment, "AUTHRAIL_PREVIOUS_EXECUTOR_PUBLIC_KEY_FILE="+filepath.Join(directory, options.PreviousExecutorKeyFile))
	}
	if options.OperatorTokenFile != "" {
		root, err := privateRoot(directory)
		if err != nil {
			return nil, err
		}
		defer root.Close()
		value, err := readPrivate(root, options.OperatorTokenFile)
		if err != nil {
			return nil, err
		}
		environment = append(environment, "AUTHRAIL_OPERATOR_TOKEN="+string(value))
	}
	return environment, nil
}
