package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

const workingCopyHeader = "# Last working configuration, written by nocert-sentinel. Edit config.yaml instead.\n"

// LoadOrRestore loads path, or the working copy when path is rejected, so a
// mistake in the file does not stop the monitoring. rejected tells why the copy
// is in use. An empty copyPath disables the copy.
func LoadOrRestore(path, copyPath string) (cfg *Config, rejected, err error) {
	cfg, err = Load(path)
	if err == nil || copyPath == "" {
		return cfg, nil, err
	}
	restored, copyErr := Load(copyPath)
	if errors.Is(copyErr, os.ErrNotExist) {
		return nil, nil, err
	}
	if copyErr != nil {
		return nil, nil, fmt.Errorf("%w (last working configuration: %w)", err, copyErr)
	}
	restored.Restored = true
	return restored, err, nil
}

// WorkingCopy renders the configuration without its enrollment credentials.
func (c *Config) WorkingCopy() ([]byte, error) {
	clean := *c
	clean.EnrollToken, clean.SentinelID = "", ""
	data, err := yaml.Marshal(&clean)
	if err != nil {
		return nil, fmt.Errorf("rendering configuration: %w", err)
	}
	return append([]byte(workingCopyHeader), data...), nil
}

// SaveWorkingCopy replaces the working copy atomically.
func SaveWorkingCopy(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), "config-*.tmp") // mode 0600
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if err = errors.Join(err, f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}
