package report

import (
	"fmt"
	"io"

	"github.com/G0delian/sentinelx/server/internal/models"
)

// Generator renders an AnalysisReport to an io.Writer.
type Generator interface {
	Generate(w io.Writer, r *models.AnalysisReport) error
}

// New returns the Generator for the given format name.
// Valid formats: text, html, markdown, sarif.
func New(format string) (Generator, error) {
	switch format {
	case "text":
		return &TextGenerator{}, nil
	case "html":
		return &HTMLGenerator{}, nil
	case "markdown", "md":
		return &MarkdownGenerator{}, nil
	case "sarif":
		return &SARIFGenerator{}, nil
	default:
		return nil, fmt.Errorf("unknown format %q (valid: text, html, markdown, sarif)", format)
	}
}
