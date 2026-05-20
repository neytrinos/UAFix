package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

const DefaultFile = ".sentinelx.json"

// Config is the project-level configuration for SentinelX tooling.
type Config struct {
	SentinelXBin      string       `json:"sentinelx_bin"`
	SourcePaths       []string     `json:"source_paths"`
	BinaryPaths       []string     `json:"binary_paths"`
	Verbose           bool         `json:"verbose"`
	Timeout           Duration     `json:"timeout"`
	SeverityThreshold string       `json:"severity_threshold"` // INFO | WARNING | HIGH | CRITICAL
	Output            OutputConfig `json:"output"`
}

// OutputConfig controls how results are rendered.
type OutputConfig struct {
	Format string `json:"format"` // text | json | html | markdown | sarif
	File   string `json:"file"`   // empty → stdout
}

// Duration is a time.Duration that round-trips as a JSON string ("5m", "30s").
type Duration struct{ time.Duration }

func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(d.String()) }
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

// Defaults returns a Config with sensible out-of-box values.
func Defaults() Config {
	return Config{
		SentinelXBin:      "./SentinelX",
		SeverityThreshold: "WARNING",
		Timeout:           Duration{5 * time.Minute},
		Output:            OutputConfig{Format: "text"},
	}
}

// Load reads the config file at path. A missing file is not an error —
// defaults are returned instead.
func Load(path string) (Config, error) {
	cfg := Defaults()

	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return cfg, nil
	}
	if err != nil {
		return cfg, err
	}

	if err := json.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("parsing %s: %w", path, err)
	}
	return cfg, nil
}

// Save writes cfg to path as indented JSON, creating or truncating the file.
func Save(path string, cfg Config) error {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
