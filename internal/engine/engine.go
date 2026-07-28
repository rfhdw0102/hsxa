package engine

import (
	"fmt"
	"log/slog"
	"os"
	"sort"

	"gopkg.in/yaml.v3"
)

// Config is the top-level structure of the fingerprints YAML file.
type Config struct {
	Protocols map[string][]Rule `yaml:"protocols"`
}

// Engine is the fingerprint matching engine that loads rules and identifies targets.
type Engine struct {
	protocols []ProtocolRules
}

// New creates a new Engine by loading fingerprint rules from the given YAML file path.
// Returns an error if the file cannot be read or parsed, or if any rule has an invalid regex.
func New(rulesPath string) (*Engine, error) {
	data, err := os.ReadFile(rulesPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read rules file %q: %w", rulesPath, err)
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse rules YAML: %w", err)
	}

	var protocols []ProtocolRules
	for protoName, rules := range cfg.Protocols {
		pr := ProtocolRules{Name: protoName}
		for i := range rules {
			if err := rules[i].compileRegex(); err != nil {
				return nil, fmt.Errorf("protocol %q rule #%d: %w", protoName, i+1, err)
			}
			// Sort rules by priority descending
			pr.Rules = append(pr.Rules, rules[i])
		}
		sort.Slice(pr.Rules, func(i, j int) bool {
			return pr.Rules[i].Priority > pr.Rules[j].Priority
		})
		protocols = append(protocols, pr)
	}

	if len(protocols) == 0 {
		return nil, fmt.Errorf("no protocols defined in rules file %q", rulesPath)
	}

	slog.Info("fingerprint engine initialized", "rules_file", rulesPath, "protocols", len(protocols))

	return &Engine{protocols: protocols}, nil
}

// Identify runs fingerprint identification on a single target. It never panics.
func (e *Engine) Identify(t Target) Result {
	defer func() {
		if r := recover(); r != nil {
			slog.Error("panic during identification", "ip", t.IP, "port", t.Port, "panic", r)
		}
	}()

	if t.Banner == "" {
		return NewUnknownResult(t)
	}

	// Truncate banner to 64KB to prevent performance issues
	banner := t.Banner
	if len(banner) > 65536 {
		banner = banner[:65536]
	}

	// Phase 1: keyword scan — collect matching rules across all protocols
	type candidate struct {
		protoName string
		rule      Rule
	}
	var candidates []candidate
	for _, pr := range e.protocols {
		for _, rule := range pr.Rules {
			if keywordMatch(rule.Keywords, banner) {
				candidates = append(candidates, candidate{protoName: pr.Name, rule: rule})
			}
		}
	}

	// Phase 2: sort candidates by priority descending
	sort.Slice(candidates, func(i, j int) bool {
		return candidates[i].rule.Priority > candidates[j].rule.Priority
	})

	// Phase 3: try regex matching in priority order
	for _, c := range candidates {
		matched, product, version, osHint := c.rule.match(banner)
		if matched {
			confidence := computeConfidence(c.rule.ConfidenceBase, version, product, osHint)
			return Result{
				IP:         t.IP,
				Port:       t.Port,
				Protocol:   c.protoName,
				Product:    product,
				Version:    version,
				OsHint:     osHint,
				Confidence: confidence,
			}
		}
	}

	// Phase 4: fallback — try protocol classification from keywords alone
	proto := classifyProtocol(banner, e.protocols)
	if proto != "" {
		return Result{
			IP:         t.IP,
			Port:       t.Port,
			Protocol:   proto,
			Product:    "",
			Version:    "",
			OsHint:     "",
			Confidence: 0.5,
		}
	}

	return NewUnknownResult(t)
}

// IdentifyBatch runs identification on a batch of targets and returns results in order.
func (e *Engine) IdentifyBatch(targets []Target) []Result {
	results := make([]Result, len(targets))
	for i, t := range targets {
		results[i] = e.Identify(t)
	}
	return results
}

// RulesCount returns the total number of loaded rules.
func (e *Engine) RulesCount() int {
	count := 0
	for _, pr := range e.protocols {
		count += len(pr.Rules)
	}
	return count
}

// classifyProtocol attempts to determine the protocol from keyword matches when regex
// matching has failed. Returns the protocol name or empty string.
func classifyProtocol(banner string, protocols []ProtocolRules) string {
	for _, pr := range protocols {
		for _, rule := range pr.Rules {
			if keywordMatch(rule.Keywords, banner) {
				return pr.Name
			}
		}
	}
	return ""
}
