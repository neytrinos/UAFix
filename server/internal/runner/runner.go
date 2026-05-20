package runner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"time"

	"github.com/G0delian/sentinelx/server/internal/models"
)

const defaultTimeout = 5 * time.Minute

// Config holds runner configuration.
type Config struct {
	// BinaryPath is the path to the compiled SentinelX executable.
	BinaryPath string
	// Timeout caps a single analysis run. Defaults to 5 minutes.
	Timeout time.Duration
}

// Runner executes SentinelX as a subprocess and parses its JSON output.
type Runner struct {
	cfg Config
}

func New(cfg Config) *Runner {
	if cfg.Timeout == 0 {
		cfg.Timeout = defaultTimeout
	}
	return &Runner{cfg: cfg}
}

// Options controls what SentinelX analyses.
type Options struct {
	SourcePaths []string
	BinaryPaths []string
	Verbose     bool
}

// Run invokes SentinelX with --json and returns the parsed report.
func (r *Runner) Run(ctx context.Context, opts Options) (*models.AnalysisReport, error) {
	if len(opts.SourcePaths) == 0 && len(opts.BinaryPaths) == 0 {
		return nil, fmt.Errorf("at least one source_path or binary_path is required")
	}

	args := buildArgs(opts)

	ctx, cancel := context.WithTimeout(ctx, r.cfg.Timeout)
	defer cancel()

	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, r.cfg.BinaryPath, args...)
	cmd.Stderr = &stderr

	out, err := cmd.Output()
	if err != nil {
		if exitErr, ok := err.(*exec.ExitError); ok {
			return nil, fmt.Errorf("SentinelX exited %d: %s", exitErr.ExitCode(), stderr.String())
		}
		return nil, fmt.Errorf("failed to start SentinelX: %w", err)
	}

	var report models.AnalysisReport
	if err := json.Unmarshal(out, &report); err != nil {
		return nil, fmt.Errorf("failed to parse SentinelX output: %w", err)
	}

	return &report, nil
}

func buildArgs(opts Options) []string {
	args := []string{"--json"}
	for _, p := range opts.SourcePaths {
		args = append(args, "--source", p)
	}
	for _, p := range opts.BinaryPaths {
		args = append(args, "--binary", p)
	}
	if opts.Verbose {
		args = append(args, "--verbose")
	}
	return args
}
