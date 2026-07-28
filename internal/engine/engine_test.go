package engine

import (
	"math"
	"os"
	"testing"
)

func TestNewEngine(t *testing.T) {
	eng, err := New("../../rules/fingerprints.yaml")
	if err != nil {
		t.Fatalf("failed to create engine: %v", err)
	}
	if eng.RulesCount() == 0 {
		t.Fatal("expected at least one rule loaded")
	}
	t.Logf("loaded %d rules across %d protocols", eng.RulesCount(), len(eng.protocols))
}

func TestEngine_Identify_SSH_OpenSSH(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.4", Port: 22,
		Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
	})

	if result.Protocol != "ssh" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "ssh")
	}
	if result.Product != "OpenSSH" {
		t.Errorf("product: got %q, want %q", result.Product, "OpenSSH")
	}
	if result.Version != "8.9p1" {
		t.Errorf("version: got %q, want %q", result.Version, "8.9p1")
	}
	if result.OsHint != "Ubuntu-3ubuntu0.10" {
		t.Errorf("os_hint: got %q, want %q", result.OsHint, "Ubuntu-3ubuntu0.10")
	}
	if result.Confidence < 0.9 {
		t.Errorf("confidence too low: %f", result.Confidence)
	}
}

func TestEngine_Identify_SSH_Dropbear(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.11", Port: 2222,
		Banner: "SSH-2.0-dropbear_2022.83",
	})

	if result.Protocol != "ssh" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "ssh")
	}
	if result.Product != "Dropbear" {
		t.Errorf("product: got %q, want %q", result.Product, "Dropbear")
	}
	if result.Version != "2022.83" {
		t.Errorf("version: got %q, want %q", result.Version, "2022.83")
	}
}

func TestEngine_Identify_HTTP_Nginx(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.5", Port: 80,
		Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html",
	})

	if result.Protocol != "http" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "http")
	}
	if result.Product != "nginx" {
		t.Errorf("product: got %q, want %q", result.Product, "nginx")
	}
	if result.Version != "1.24.0" {
		t.Errorf("version: got %q, want %q", result.Version, "1.24.0")
	}
}

func TestEngine_Identify_HTTP_Apache(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.6", Port: 443,
		Banner: "HTTP/1.1 200 OK\r\nServer: Apache/2.4.57 (Unix)",
	})

	if result.Protocol != "http" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "http")
	}
	if result.Product != "Apache" {
		t.Errorf("product: got %q, want %q", result.Product, "Apache")
	}
	if result.Version != "2.4.57" {
		t.Errorf("version: got %q, want %q", result.Version, "2.4.57")
	}
}

func TestEngine_Identify_HTTP_Jetty(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.7", Port: 8080,
		Banner: "HTTP/1.1 404 Not Found\r\nServer: Jetty(9.4.48.v20220622)\r\nContent-Type: text/html",
	})

	if result.Protocol != "http" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "http")
	}
	if result.Product != "Jetty" {
		t.Errorf("product: got %q, want %q", result.Product, "Jetty")
	}
	if result.Version != "9.4.48.v20220622" {
		t.Errorf("version: got %q, want %q", result.Version, "9.4.48.v20220622")
	}
}

func TestEngine_Identify_MySQL(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.8", Port: 3306,
		Banner: "mysql_native_password\x00\x00\x00\n8.0.35\x00\x00\x00",
	})

	if result.Protocol != "mysql" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "mysql")
	}
	if result.Product != "MySQL" {
		t.Errorf("product: got %q, want %q", result.Product, "MySQL")
	}
	if result.Version != "8.0.35" {
		t.Errorf("version: got %q, want %q", result.Version, "8.0.35")
	}
}

func TestEngine_Identify_Redis(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.9", Port: 6379,
		Banner: "-NOAUTH Authentication required.\r\nredis_version:5.0.7",
	})

	if result.Protocol != "redis" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "redis")
	}
	if result.Product != "Redis" {
		t.Errorf("product: got %q, want %q", result.Product, "Redis")
	}
	if result.Version != "5.0.7" {
		t.Errorf("version: got %q, want %q", result.Version, "5.0.7")
	}
}

func TestEngine_Identify_FTP_ProFTPD(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.10", Port: 21,
		Banner: "220 ProFTPD 1.3.5 Server ready.",
	})

	if result.Protocol != "ftp" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "ftp")
	}
	if result.Product != "ProFTPD" {
		t.Errorf("product: got %q, want %q", result.Product, "ProFTPD")
	}
	if result.Version != "1.3.5" {
		t.Errorf("version: got %q, want %q", result.Version, "1.3.5")
	}
}

func TestEngine_Identify_FTP_vsFTPd(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.12", Port: 2121,
		Banner: "220-Welcome to vsFTPd 3.0.3",
	})

	if result.Protocol != "ftp" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "ftp")
	}
	if result.Product != "vsFTPd" {
		t.Errorf("product: got %q, want %q", result.Product, "vsFTPd")
	}
	if result.Version != "3.0.3" {
		t.Errorf("version: got %q, want %q", result.Version, "3.0.3")
	}
}

func TestEngine_Identify_Unknown(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.13", Port: 9999,
		Banner: "SomeUnknownService v1.0",
	})

	if result.Protocol != "unknown" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "unknown")
	}
	if result.Confidence != 0.0 {
		t.Errorf("confidence: got %f, want 0", result.Confidence)
	}
}

func TestEngine_Identify_EmptyBanner(t *testing.T) {
	eng := mustNewEngine(t)

	result := eng.Identify(Target{
		IP: "1.2.3.14", Port: 5432,
		Banner: "",
	})

	if result.Protocol != "unknown" {
		t.Errorf("protocol: got %q, want %q", result.Protocol, "unknown")
	}
}

func TestEngine_IdentifyBatch(t *testing.T) {
	eng := mustNewEngine(t)

	targets := []Target{
		{IP: "1.2.3.4", Port: 22, Banner: "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"},
		{IP: "1.2.3.5", Port: 80, Banner: "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0"},
		{IP: "1.2.3.13", Port: 9999, Banner: "Unknown"},
	}

	results := eng.IdentifyBatch(targets)

	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}

	if results[0].Protocol == "unknown" {
		t.Error("first result should be identified")
	}
	if results[2].Protocol != "unknown" {
		t.Error("third result should be unknown")
	}
}

func TestComputeConfidence(t *testing.T) {
	tests := []struct {
		name     string
		base     float64
		version  string
		product  string
		osHint   string
		expected float64
	}{
		{"full match", 0.9, "1.0", "nginx", "Ubuntu", 0.95},
		{"product+version only", 0.9, "1.0", "nginx", "", 0.9},
		{"product only", 0.9, "", "nginx", "", 0.75},
		{"clamped at 1.0", 1.0, "1.0", "nginx", "Ubuntu", 1.0},
		{"clamped at 0.0", -0.5, "", "", "", 0.0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := computeConfidence(tt.base, tt.version, tt.product, tt.osHint)
			if math.Abs(got-tt.expected) > 0.001 {
				t.Errorf("got %f, want %f", got, tt.expected)
			}
		})
	}
}

func mustNewEngine(t *testing.T) *Engine {
	t.Helper()

	paths := []string{
		"../../rules/fingerprints.yaml",
		"../rules/fingerprints.yaml",
		"rules/fingerprints.yaml",
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			eng, err := New(p)
			if err != nil {
				t.Fatalf("failed to create engine from %s: %v", p, err)
			}
			return eng
		}
	}
	t.Fatal("could not find fingerprints.yaml in any known location")
	return nil
}
