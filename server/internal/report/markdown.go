package report

import (
	"fmt"
	"io"
	"time"

	"github.com/G0delian/sentinelx/server/internal/models"
	"github.com/G0delian/sentinelx/server/internal/severity"
)

// MarkdownGenerator produces a GitHub-flavoured Markdown report.
type MarkdownGenerator struct{}

func (g *MarkdownGenerator) Generate(w io.Writer, r *models.AnalysisReport) error {
	fmt.Fprintf(w, "# SentinelX Security Report\n\n")
	fmt.Fprintf(w, "_Generated: %s — %d file(s) analyzed_\n\n",
		time.Now().Format("2006-01-02 15:04:05"), r.FilesAnalyzed)

	if !r.IssuesFound {
		fmt.Fprintln(w, "✅ **No security issues found.**")
		return nil
	}

	counts := severity.Counts(r)
	fmt.Fprintln(w, "## Summary\n")
	fmt.Fprintln(w, "| Severity | Count |")
	fmt.Fprintln(w, "|----------|------:|")
	for _, sev := range []string{"CRITICAL", "HIGH", "WARNING", "INFO"} {
		if n := counts[sev]; n > 0 {
			fmt.Fprintf(w, "| %s | %d |\n", sev, n)
		}
	}
	fmt.Fprintln(w)

	fmt.Fprintln(w, "## Findings\n")
	for i, f := range r.Findings {
		fmt.Fprintf(w, "### %d. `%s` — **%s**\n\n", i+1, f.Kind, f.Severity)

		if f.File != "" {
			loc := f.File
			if f.Line > 0 {
				loc = fmt.Sprintf("%s:%d", f.File, f.Line)
			}
			fmt.Fprintf(w, "**Location:** `%s`\n\n", loc)
		}

		fmt.Fprintf(w, "%s\n\n", f.Message)
		fmt.Fprintln(w, "---")
		fmt.Fprintln(w)
	}

	return nil
}
