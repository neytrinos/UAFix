package report

import (
	"fmt"
	"io"
	"os"

	"github.com/G0delian/sentinelx/server/internal/models"
	"github.com/G0delian/sentinelx/server/internal/severity"
)

const (
	ansiReset  = "\033[0m"
	ansiBold   = "\033[1m"
	ansiGreen  = "\033[32m"
	ansiYellow = "\033[33m"
	ansiRed    = "\033[31m"
	ansiCyan   = "\033[36m"
	ansiGray   = "\033[90m"
)

func colorsOn() bool {
	return os.Getenv("NO_COLOR") == "" && os.Getenv("TERM") != "dumb"
}

func sevColor(sev string) string {
	if !colorsOn() {
		return ""
	}
	switch sev {
	case "CRITICAL":
		return ansiBold + ansiRed
	case "HIGH":
		return ansiRed
	case "WARNING":
		return ansiYellow
	case "INFO":
		return ansiCyan
	}
	return ""
}

// TextGenerator writes human-readable, ANSI-coloured output.
type TextGenerator struct{}

func (g *TextGenerator) Generate(w io.Writer, r *models.AnalysisReport) error {
	reset, bold, gray, green := "", "", "", ""
	if colorsOn() {
		reset, bold, gray, green = ansiReset, ansiBold, ansiGray, ansiGreen
	}

	fmt.Fprintf(w, "%sSentinelX Report%s  %s(%d file(s) analyzed)%s\n\n",
		bold, reset, gray, r.FilesAnalyzed, reset)

	if !r.IssuesFound {
		fmt.Fprintf(w, "%s✓ No issues found%s\n", green, reset)
		return nil
	}

	counts := severity.Counts(r)
	for _, sev := range []string{"CRITICAL", "HIGH", "WARNING", "INFO"} {
		if n := counts[sev]; n > 0 {
			col := sevColor(sev)
			fmt.Fprintf(w, "  %s%-8s%s %d\n", col, sev, reset, n)
		}
	}
	fmt.Fprintln(w)

	for i, f := range r.Findings {
		col := sevColor(f.Severity)
		fmt.Fprintf(w, "%s[%d]%s %s[%s%s%s]%s %s%s%s\n",
			bold, i+1, reset,
			col, f.Severity, reset, col, reset,
			bold, f.Kind, reset)

		if f.File != "" {
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			fmt.Fprintf(w, "    %s%s%s\n", gray, loc, reset)
		}
		fmt.Fprintf(w, "    %s\n\n", f.Message)
	}

	return nil
}
