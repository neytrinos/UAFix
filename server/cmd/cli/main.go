// sentinelx-cli — user-friendly CLI wrapper around SentinelX with coloured
// output, config-file support, and per-run format selection.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"strings"

	"github.com/G0delian/sentinelx/server/internal/config"
	"github.com/G0delian/sentinelx/server/internal/report"
	"github.com/G0delian/sentinelx/server/internal/runner"
	"github.com/G0delian/sentinelx/server/internal/severity"
)

// multiFlag collects repeated --source / --binary values.
type multiFlag []string

func (m *multiFlag) String() string  { return strings.Join(*m, ", ") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

func main() {
	var sources, binaries multiFlag

	cfgFile   := flag.String("config",    config.DefaultFile, "config file path")
	sentinelx := flag.String("sentinelx", "",                 "SentinelX binary (overrides config)")
	format    := flag.String("format",    "",                 "output format: text|json|html|markdown|sarif")
	output    := flag.String("output",    "",                 "output file (default: stdout)")
	verbose   := flag.Bool("verbose",     false,              "show INFO-level findings")
	flag.Var(&sources,  "source", "source path to analyze (repeatable)")
	flag.Var(&binaries, "binary", "binary path to analyze (repeatable)")
	flag.Parse()

	cfg, err := config.Load(*cfgFile)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	// CLI flags override config values
	if *sentinelx != ""   { cfg.SentinelXBin = *sentinelx }
	if *verbose           { cfg.Verbose = true }
	if *format != ""      { cfg.Output.Format = *format }
	if *output != ""      { cfg.Output.File = *output }
	if len(sources) > 0   { cfg.SourcePaths = sources }
	if len(binaries) > 0  { cfg.BinaryPaths = binaries }

	if len(cfg.SourcePaths) == 0 && len(cfg.BinaryPaths) == 0 {
		fmt.Fprintln(os.Stderr, "error: no source or binary paths (use --source/--binary or set them in .sentinelx.json)")
		os.Exit(1)
	}

	r := runner.New(runner.Config{
		BinaryPath: cfg.SentinelXBin,
		Timeout:    cfg.Timeout.Duration,
	})

	rep, err := r.Run(context.Background(), runner.Options{
		SourcePaths: cfg.SourcePaths,
		BinaryPaths: cfg.BinaryPaths,
		Verbose:     cfg.Verbose,
	})
	if err != nil {
		log.Fatalf("analysis: %v", err)
	}

	// Select output writer
	w := os.Stdout
	if cfg.Output.File != "" {
		f, err := os.Create(cfg.Output.File)
		if err != nil {
			log.Fatalf("output file: %v", err)
		}
		defer f.Close()
		w = f
	}

	// Render
	if cfg.Output.Format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rep); err != nil {
			log.Fatalf("json: %v", err)
		}
	} else {
		gen, err := report.New(cfg.Output.Format)
		if err != nil {
			log.Fatalf("report: %v", err)
		}
		if err := gen.Generate(w, rep); err != nil {
			log.Fatalf("render: %v", err)
		}
	}

	if rep.IssuesFound && severity.ExceedsThreshold(rep, cfg.SeverityThreshold) {
		os.Exit(1)
	}
}
