package severity

import "github.com/G0delian/sentinelx/server/internal/models"

var rank = map[string]int{
	"INFO": 0, "WARNING": 1, "HIGH": 2, "CRITICAL": 3,
}

// ExceedsThreshold reports whether any finding's severity is >= threshold.
func ExceedsThreshold(r *models.AnalysisReport, threshold string) bool {
	min := rank[threshold]
	for _, f := range r.Findings {
		if rank[f.Severity] >= min {
			return true
		}
	}
	return false
}

// Counts returns the number of findings per severity level.
func Counts(r *models.AnalysisReport) map[string]int {
	m := map[string]int{"CRITICAL": 0, "HIGH": 0, "WARNING": 0, "INFO": 0}
	for _, f := range r.Findings {
		m[f.Severity]++
	}
	return m
}
