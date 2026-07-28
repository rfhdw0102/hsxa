// Package client implements the CLI client for the banner fingerprint system.
package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"awesomeProject1/internal/engine"
)

const defaultTimeout = 60 * time.Second

// Run reads a local JSON file of targets, sends them to the server, and displays results.
// Returns an error only for fatal failures (file I/O, network).
func Run(filePath, serverURL string) error {
	// Read input file
	data, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("failed to read input file %q: %w", filePath, err)
	}

	// Parse targets
	var targets []engine.Target
	if err := json.Unmarshal(data, &targets); err != nil {
		return fmt.Errorf("failed to parse input JSON: %w", err)
	}

	if len(targets) == 0 {
		fmt.Println("No targets in input file.")
		return nil
	}

	fmt.Printf("Sending %d target(s) to %s/fingerprint...\n\n", len(targets), strings.TrimSuffix(serverURL, "/"))

	// Build request
	reqBody := engine.BatchRequest{Targets: targets}
	bodyBytes, err := json.Marshal(reqBody)
	if err != nil {
		return fmt.Errorf("failed to marshal request: %w", err)
	}

	url := strings.TrimSuffix(serverURL, "/") + "/fingerprint"
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(bodyBytes))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")

	// Send request
	client := &http.Client{Timeout: defaultTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to connect to server: %w", err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return fmt.Errorf("failed to read response: %w", err)
	}

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("server returned %d: %s", resp.StatusCode, string(respBody))
	}

	var batchResp engine.BatchResponse
	if err := json.Unmarshal(respBody, &batchResp); err != nil {
		return fmt.Errorf("failed to parse response: %w", err)
	}

	// Display results
	printResults(batchResp.Results)
	return nil
}

// printResults formats and prints the identification results as a table.
func printResults(results []engine.Result) {
	if len(results) == 0 {
		fmt.Println("No results.")
		return
	}

	// Header
	fmt.Println(strings.Repeat("─", 100))
	fmt.Printf("%-18s %-6s %-10s %-20s %-16s %-18s %-8s\n",
		"IP", "PORT", "PROTOCOL", "PRODUCT", "VERSION", "OS_HINT", "CONF")
	fmt.Println(strings.Repeat("─", 100))

	for _, r := range results {
		protocol := r.Protocol
		product := r.Product
		version := r.Version
		osHint := r.OsHint
		conf := fmt.Sprintf("%.2f", r.Confidence)

		// Color-code by confidence
		if r.Confidence >= 0.9 {
			conf = "\033[32m" + conf + "\033[0m" // green
		} else if r.Confidence >= 0.5 {
			conf = "\033[33m" + conf + "\033[0m" // yellow
		} else {
			conf = "\033[90m" + conf + "\033[0m" // gray
		}

		fmt.Printf("%-18s %-6d %-10s %-20s %-16s %-18s %s\n",
			r.IP, r.Port, truncate(protocol, 10), truncate(product, 20),
			truncate(version, 16), truncate(osHint, 18), conf)
	}
	fmt.Println(strings.Repeat("─", 100))

	// Summary
	var identified int
	for _, r := range results {
		if r.Protocol != "unknown" {
			identified++
		}
	}
	fmt.Printf("\n%d/%d targets identified.\n", identified, len(results))
}

// truncate shortens a string to maxLen characters.
func truncate(s string, maxLen int) string {
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-1] + "…"
}
