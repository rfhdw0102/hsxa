package server

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"sync/atomic"

	"awesomeProject1/internal/engine"
)

// Handler holds the HTTP handler dependencies.
type Handler struct {
	engine  *engine.Engine
	healthy atomic.Bool
}

// NewHandler creates a new Handler with the given fingerprint engine.
func NewHandler(eng *engine.Engine) *Handler {
	h := &Handler{engine: eng}
	h.healthy.Store(true)
	return h
}

// RegisterRoutes registers the handler's routes on the given ServeMux.
func (h *Handler) RegisterRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /fingerprint", withRecover(h.handleFingerprint))
	mux.HandleFunc("GET /health", withRecover(h.handleHealth))
}

// handleFingerprint processes a batch fingerprint identification request.
func (h *Handler) handleFingerprint(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "only POST is allowed")
		return
	}

	// Limit request body size to ~5MB (1000 records × ~5KB each) + overhead
	r.Body = http.MaxBytesReader(w, r.Body, 5<<20)

	var req engine.BatchRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}

	if len(req.Targets) == 0 {
		writeJSON(w, http.StatusOK, engine.BatchResponse{Results: []engine.Result{}})
		return
	}

	if len(req.Targets) > 1000 {
		writeError(w, http.StatusRequestEntityTooLarge, "batch size exceeds limit of 1000")
		return
	}

	// Process each target; Identify never panics
	results := h.engine.IdentifyBatch(req.Targets)

	slog.Info("fingerprint batch processed", "count", len(results))
	writeJSON(w, http.StatusOK, engine.BatchResponse{Results: results})
}

// handleHealth returns the health status of the service.
func (h *Handler) handleHealth(w http.ResponseWriter, r *http.Request) {
	if !h.healthy.Load() {
		writeJSON(w, http.StatusServiceUnavailable, engine.HealthResponse{
			Status:      "degraded",
			RulesLoaded: h.engine.RulesCount(),
		})
		return
	}
	writeJSON(w, http.StatusOK, engine.HealthResponse{
		Status:      "ok",
		RulesLoaded: h.engine.RulesCount(),
	})
}

// MarkUnhealthy sets the health status to degraded.
func (h *Handler) MarkUnhealthy() {
	h.healthy.Store(false)
}

// MarkHealthy sets the health status to ok.
func (h *Handler) MarkHealthy() {
	h.healthy.Store(true)
}

// withRecover wraps an HTTP handler with panic recovery.
func withRecover(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				slog.Error("panic in HTTP handler", "path", r.URL.Path, "method", r.Method, "panic", rec)
				writeError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		fn(w, r)
	}
}

// writeJSON writes v as JSON to the response writer with the given status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Error("failed to write JSON response", "error", err)
	}
}

// writeError writes a JSON error response.
func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
