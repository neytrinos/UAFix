// sentinelx-report — standalone report generator.
// Reads SentinelX JSON output (file or stdin) and converts it to
// html, markdown, or sarif.
//
// Example:
//
//	./SentinelX --json | sentinelx-report --format html -o report.html
//	sentinelx-report --format sarif --input results.json -o results.sarif
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"

	"github.com/G0delian/sentinelx/server/internal/models"
	"github.com/G0delian/sentinelx/server/internal/report"
)

func main() {
	format := flag.String("format", "html", "output format: html|markdown|sarif")
	input  := flag.String("input",  "",     "input JSON file (default: stdin)")
	output := flag.String("output", "",     "output file (default: stdout)")
	flag.Parse()

	// Input
	in := os.Stdin
	if *input != "" {
		f, err := os.Open(*input)
		if err != nil {
			log.Fatalf("open input: %v", err)
		}
		defer f.Close()
		in = f
	}

	var r models.AnalysisReport
	if err := json.NewDecoder(in).Decode(&r); err != nil {
		log.Fatalf("decode JSON: %v", err)
	}

	// Output
	out := os.Stdout
	if *output != "" {
		f, err := os.Create(*output)
		if err != nil {
			log.Fatalf("create output: %v", err)
		}
		defer f.Close()
		out = f
	}

	gen, err := report.New(*format)
	if err != nil {
		log.Fatalf("report: %v", err)
	}
	if err := gen.Generate(out, &r); err != nil {
		log.Fatalf("generate: %v", err)
	}
}
