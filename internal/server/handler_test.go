package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"awesomeProject1/internal/engine"
)

func mustNewHandler(t *testing.T) *Handler {
	t.Helper()
	eng, err := engine.New("../../rules/fingerprints.yaml")
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	return NewHandler(eng)
}

func TestHealthEndpoint(t *testing.T) {
	h := mustNewHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}

	var resp engine.HealthResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if resp.Status != "ok" {
		t.Errorf("status: got %q, want ok", resp.Status)
	}
	if resp.RulesLoaded == 0 {
		t.Error("expected rules_loaded > 0")
	}
}

func TestFingerprintEndpoint_ValidRequest(t *testing.T) {
	h := mustNewHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	body := `{"targets":[
		{"ip":"1.2.3.4","port":22,"banner":"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"},
		{"ip":"1.2.3.5","port":80,"banner":"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"},
		{"ip":"1.2.3.99","port":9999,"banner":"UnknownThing"}
	]}`

	req := httptest.NewRequest(http.MethodPost, "/fingerprint", bytes.NewReader([]byte(body)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d: %s", rec.Code, rec.Body.String())
	}

	var resp engine.BatchResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("failed to parse response: %v", err)
	}
	if len(resp.Results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(resp.Results))
	}

	if resp.Results[0].Protocol != "ssh" {
		t.Errorf("result 0 protocol: got %q, want ssh", resp.Results[0].Protocol)
	}
	if resp.Results[1].Protocol != "http" {
		t.Errorf("result 1 protocol: got %q, want http", resp.Results[1].Protocol)
	}
	if resp.Results[2].Protocol != "unknown" {
		t.Errorf("result 2 protocol: got %q, want unknown", resp.Results[2].Protocol)
	}
}

func TestFingerprintEndpoint_InvalidJSON(t *testing.T) {
	h := mustNewHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/fingerprint", bytes.NewReader([]byte("not json")))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("expected 400, got %d", rec.Code)
	}
}

func TestFingerprintEndpoint_EmptyTargets(t *testing.T) {
	h := mustNewHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodPost, "/fingerprint",
		bytes.NewReader([]byte(`{"targets":[]}`)))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("expected 200, got %d", rec.Code)
	}
}

func TestFingerprintEndpoint_MethodNotAllowed(t *testing.T) {
	h := mustNewHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	req := httptest.NewRequest(http.MethodGet, "/fingerprint", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("expected 405, got %d", rec.Code)
	}
}

func TestPanicRecovery(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /panic-test", withRecover(func(w http.ResponseWriter, r *http.Request) {
		panic("test panic")
	}))

	req := httptest.NewRequest(http.MethodGet, "/panic-test", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusInternalServerError {
		t.Errorf("expected 500, got %d", rec.Code)
	}
}

func TestMarkUnhealthy(t *testing.T) {
	h := mustNewHandler(t)
	mux := http.NewServeMux()
	h.RegisterRoutes(mux)

	h.MarkUnhealthy()

	req := httptest.NewRequest(http.MethodGet, "/health", nil)
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("expected 503, got %d", rec.Code)
	}
}
