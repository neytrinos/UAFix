package models

// Finding mirrors the JSON object SentinelX emits per issue.
type Finding struct {
	File     string `json:"file"`
	Line     int    `json:"line"`
	Function string `json:"function"`
	Buffer   string `json:"buffer"`
	Kind     string `json:"kind"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
}

// AnalysisReport mirrors the top-level JSON output of SentinelX --json.
type AnalysisReport struct {
	FilesAnalyzed int       `json:"files_analyzed"`
	IssuesFound   bool      `json:"issues_found"`
	Findings      []Finding `json:"findings"`
}
