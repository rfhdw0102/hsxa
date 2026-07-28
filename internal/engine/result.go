// Package engine implements the banner fingerprint matching engine.
package engine

// Target represents a single scan target received from the client.
type Target struct {
	IP     string `json:"ip"`
	Port   int    `json:"port"`
	Banner string `json:"banner"`
}

// Result represents the fingerprint identification result for a single target.
type Result struct {
	IP         string  `json:"ip"`
	Port       int     `json:"port"`
	Protocol   string  `json:"protocol"`
	Product    string  `json:"product"`
	Version    string  `json:"version"`
	OsHint     string  `json:"os_hint"`
	Confidence float64 `json:"confidence"`
}

// BatchRequest is the JSON body for POST /fingerprint.
type BatchRequest struct {
	Targets []Target `json:"targets"`
}

// BatchResponse is the JSON body returned by POST /fingerprint.
type BatchResponse struct {
	Results []Result `json:"results"`
}

// HealthResponse is the JSON body returned by GET /health.
type HealthResponse struct {
	Status      string `json:"status"`
	RulesLoaded int    `json:"rules_loaded"`
}

// NewUnknownResult returns a result for a target that could not be identified.
func NewUnknownResult(t Target) Result {
	return Result{
		IP:         t.IP,
		Port:       t.Port,
		Protocol:   "unknown",
		Product:    "",
		Version:    "",
		OsHint:     "",
		Confidence: 0.0,
	}
}
