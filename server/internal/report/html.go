package report

import (
	"html/template"
	"io"
	"time"

	"github.com/G0delian/sentinelx/server/internal/models"
	"github.com/G0delian/sentinelx/server/internal/severity"
)

// HTMLGenerator produces a self-contained HTML report.
type HTMLGenerator struct{}

type htmlData struct {
	GeneratedAt   string
	FilesAnalyzed int
	IssuesFound   bool
	Findings      []models.Finding
	Counts        map[string]int
}

var htmlTmpl = template.Must(template.New("report").Parse(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SentinelX Report</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;min-height:100vh}
.container{max-width:900px;margin:0 auto;padding:2rem 1rem}
header{margin-bottom:2rem}
header h1{font-size:1.8rem;color:#f1f5f9;margin-bottom:.3rem}
header p{color:#64748b;font-size:.9rem}
.summary{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:1rem;margin-bottom:2rem}
.stat{background:#1e293b;border-radius:8px;padding:1.2rem;text-align:center}
.stat .val{font-size:2rem;font-weight:700}
.stat .lbl{font-size:.8rem;color:#94a3b8;margin-top:.2rem}
.c-val{color:#ef4444}.h-val{color:#f97316}.w-val{color:#eab308}.i-val{color:#3b82f6}
.findings{display:flex;flex-direction:column;gap:1rem}
.finding{background:#1e293b;border-radius:8px;padding:1.25rem;border-left:4px solid}
.CRITICAL{border-color:#ef4444}.HIGH{border-color:#f97316}.WARNING{border-color:#eab308}.INFO{border-color:#3b82f6}
.fhead{display:flex;align-items:center;gap:.75rem;margin-bottom:.75rem;flex-wrap:wrap}
.badge{padding:.2rem .6rem;border-radius:4px;font-size:.75rem;font-weight:700;letter-spacing:.04em}
.bCRITICAL{background:#ef4444;color:#fff}.bHIGH{background:#f97316;color:#fff}
.bWARNING{background:#eab308;color:#000}.bINFO{background:#3b82f6;color:#fff}
.kind{font-family:monospace;font-size:.85rem;color:#94a3b8}
.loc{font-family:monospace;font-size:.85rem;color:#64748b;margin-bottom:.5rem}
.msg{color:#cbd5e1;font-size:.95rem;line-height:1.5}
.empty{text-align:center;padding:4rem;color:#22c55e;font-size:1.2rem}
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>SentinelX Security Report</h1>
    <p>Generated {{.GeneratedAt}} &middot; {{.FilesAnalyzed}} file(s) analyzed</p>
  </header>
  {{if .IssuesFound}}
  <div class="summary">
    <div class="stat"><div class="val c-val">{{index .Counts "CRITICAL"}}</div><div class="lbl">CRITICAL</div></div>
    <div class="stat"><div class="val h-val">{{index .Counts "HIGH"}}</div>   <div class="lbl">HIGH</div></div>
    <div class="stat"><div class="val w-val">{{index .Counts "WARNING"}}</div><div class="lbl">WARNING</div></div>
    <div class="stat"><div class="val i-val">{{index .Counts "INFO"}}</div>   <div class="lbl">INFO</div></div>
  </div>
  <div class="findings">
    {{range .Findings}}
    <div class="finding {{.Severity}}">
      <div class="fhead">
        <span class="badge b{{.Severity}}">{{.Severity}}</span>
        <span class="kind">{{.Kind}}</span>
      </div>
      {{if .File}}<div class="loc">{{.File}}{{if .Line}}:{{.Line}}{{end}}</div>{{end}}
      <div class="msg">{{.Message}}</div>
    </div>
    {{end}}
  </div>
  {{else}}
  <div class="empty">✓ No security issues found</div>
  {{end}}
</div>
</body>
</html>
`))

func (g *HTMLGenerator) Generate(w io.Writer, r *models.AnalysisReport) error {
	data := htmlData{
		GeneratedAt:   time.Now().Format("2006-01-02 15:04:05"),
		FilesAnalyzed: r.FilesAnalyzed,
		IssuesFound:   r.IssuesFound,
		Findings:      r.Findings,
		Counts:        severity.Counts(r),
	}
	return htmlTmpl.Execute(w, data)
}
