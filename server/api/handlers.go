package api

import (
	"encoding/json"
	"net/http"

	"github.com/G0delian/sentinelx/server/internal/runner"
)

// Handler wires HTTP routes to the runner.
type Handler struct {
	runner *runner.Runner
}

func NewHandler(r *runner.Runner) *Handler {
	return &Handler{runner: r}
}

// Routes returns the configured ServeMux.
// Requires Go 1.22+ for method-qualified patterns ("POST /path").
func (h *Handler) Routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /api/v1/analyze", h.analyze)
	mux.HandleFunc("GET /health", h.health)
	return mux
}

// analyzeRequest is the JSON body expected by POST /api/v1/analyze.
type analyzeRequest struct {
	SourcePaths []string `json:"source_paths"`
	BinaryPaths []string `json:"binary_paths"`
	Verbose     bool     `json:"verbose"`
}

func (h *Handler) analyze(w http.ResponseWriter, r *http.Request) {
	var req analyzeRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return
	}

	report, err := h.runner.Run(r.Context(), runner.Options{
		SourcePaths: req.SourcePaths,
		BinaryPaths: req.BinaryPaths,
		Verbose:     req.Verbose,
	})
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusOK, report)
}

func (h *Handler) health(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v) //nolint:errcheck
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}
