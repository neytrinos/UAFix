// sentinelx-cicd — CI/CD integration tool.
//
// Runs SentinelX analysis, emits GitHub Actions annotations, optionally
// writes a SARIF file, and exits non-zero when findings exceed the
// configured severity threshold.
//
// GitHub Actions usage:
//
//	- name: Security scan
//	  run: sentinelx-cicd --sarif results.sarif --threshold HIGH
//	- uses: github/codeql-action/upload-sarif@v3
//	  with: { sarif_file: results.sarif }
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/G0delian/sentinelx/server/internal/config"
	"github.com/G0delian/sentinelx/server/internal/report"
	"github.com/G0delian/sentinelx/server/internal/runner"
	"github.com/G0delian/sentinelx/server/internal/severity"
)

func main() {
	cfgFile   := flag.String("config",    config.DefaultFile, "config file")
	sentinelx := flag.String("sentinelx", "",                 "SentinelX binary path (overrides config)")
	sarifOut  := flag.String("sarif",     "",                 "write SARIF report to this file")
	threshold := flag.String("threshold", "",                 "override severity threshold (INFO|WARNING|HIGH|CRITICAL)")
	flag.Parse()

	cfg, err := config.Load(*cfgFile)
	if err != nil {
		log.Fatalf("config: %v", err)
	}
	if *sentinelx != "" { cfg.SentinelXBin = *sentinelx }
	if *threshold != "" { cfg.SeverityThreshold = *threshold }

	inGHA := os.Getenv("GITHUB_ACTIONS") == "true"

	r := runner.New(runner.Config{
		BinaryPath: cfg.SentinelXBin,
		Timeout:    cfg.Timeout.Duration,
	})

	rep, err := r.Run(context.Background(), runner.Options{
		SourcePaths: cfg.SourcePaths,
		BinaryPaths: cfg.BinaryPaths,
	})
	if err != nil {
		if inGHA {
			fmt.Printf("::error::SentinelX failed: %v\n", err)
		}
		log.Fatalf("analysis: %v", err)
	}

	// GitHub Actions workflow annotations
	if inGHA {
		for _, f := range rep.Findings {
			level := ghaLevel(f.Severity)
			loc := ""
			if f.File != "" {
				loc = fmt.Sprintf(" file=%s", f.File)
				if f.Line > 0 {
					loc += fmt.Sprintf(",line=%d", f.Line)
				}
			}
			fmt.Printf("::%s%s::[%s] %s\n", level, loc, f.Kind, f.Message)
		}
	}

	// SARIF output (for GitHub Security tab)
	if *sarifOut != "" {
		sf, err := os.Create(*sarifOut)
		if err != nil {
			log.Fatalf("create SARIF file: %v", err)
		}
		defer sf.Close()

		gen, _ := report.New("sarif")
		if err := gen.Generate(sf, rep); err != nil {
			log.Fatalf("SARIF: %v", err)
		}
		if inGHA {
			fmt.Printf("::notice::SARIF report written to %s\n", *sarifOut)
		} else {
			fmt.Printf("SARIF written to %s\n", *sarifOut)
		}
	}

	// Summary line (always printed, useful in CI logs)
	counts := severity.Counts(rep)
	fmt.Printf("Results — CRITICAL:%d  HIGH:%d  WARNING:%d  INFO:%d\n",
		counts["CRITICAL"], counts["HIGH"], counts["WARNING"], counts["INFO"])

	if rep.IssuesFound && severity.ExceedsThreshold(rep, cfg.SeverityThreshold) {
		os.Exit(1)
	}
}

func ghaLevel(sev string) string {
	switch sev {
	case "CRITICAL", "HIGH":
		return "error"
	case "WARNING":
		return "warning"
	default:
		return "notice"
	}
}
