package sidecar

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

// Save state only after its complete private replacement is durable.
func savePrivateJSON(path string, state any, maximum int) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return errors.New("sidecar state directory cannot be created")
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("sidecar state directory has unsafe permissions")
	}
	if old, err := os.Lstat(path); err == nil &&
		(!old.Mode().IsRegular() || old.Mode().Perm()&0077 != 0) {
		return errors.New("sidecar state file has unsafe permissions")
	} else if err != nil && !errors.Is(err, os.ErrNotExist) {
		return errors.New("sidecar state file cannot be inspected")
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > maximum {
		return errors.New("sidecar state cannot be encoded")
	}
	file, err := os.CreateTemp(dir, ".authrail-state-*")
	if err != nil {
		return errors.New("sidecar state cannot be written")
	}
	temp := file.Name()
	defer os.Remove(temp)
	if err := file.Chmod(0600); err != nil {
		file.Close()
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temp, path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}
