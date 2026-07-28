package engine

import (
	"fmt"
	"regexp"
	"strings"
)

// Rule represents a single fingerprint matching rule loaded from YAML configuration.
type Rule struct {
	Keywords        []string `yaml:"keywords"`
	Regex           string   `yaml:"regex"`
	Product         string   `yaml:"product"`
	OsHint          string   `yaml:"os_hint"`
	ConfidenceBase  float64  `yaml:"confidence_base"`
	Priority        int      `yaml:"priority"`
	compiledRegex   *regexp.Regexp
}

// ProtocolRules groups fingerprint rules by protocol.
type ProtocolRules struct {
	Name  string
	Rules []Rule
}

// compileRegex compiles the Rule's regex pattern (if non-empty) into a compiledRegexp.
// Returns an error if regex compilation fails.
func (r *Rule) compileRegex() error {
	if r.Regex == "" {
		return nil
	}
	compiled, err := regexp.Compile(r.Regex)
	if err != nil {
		return fmt.Errorf("failed to compile regex %q: %w", r.Regex, err)
	}
	r.compiledRegex = compiled
	return nil
}

// match tests a banner against this rule. Returns true and populates result fields on success.
func (r *Rule) match(banner string) (bool, string, string, string) {
	if r.compiledRegex == nil {
		return false, "", "", ""
	}
	match := r.compiledRegex.FindStringSubmatch(banner)
	if match == nil {
		return false, "", "", ""
	}
	version := ""
	osHint := ""
	product := r.Product

	for i, name := range r.compiledRegex.SubexpNames() {
		if i == 0 || name == "" {
			continue
		}
		val := ""
		if i < len(match) {
			val = match[i]
		}
		switch name {
		case "version":
			version = val
		case "os":
			osHint = val
		case "product":
			product = val
		}
	}

	// Resolve template variables in product and os_hint
	osHint = resolveTemplate(r.OsHint, version, osHint, product)
	product = resolveTemplate(product, version, osHint, product)

	return true, product, version, osHint
}

// resolveTemplate replaces ${version}, ${os}, ${product} placeholders in template.
func resolveTemplate(tmpl, version, osHint, product string) string {
	if tmpl == "" {
		return ""
	}
	replacer := strings.NewReplacer(
		"${version}", version,
		"${os}", osHint,
		"${product}", product,
	)
	return replacer.Replace(tmpl)
}

// keywordMatch checks if the banner contains ALL keywords specified in the rule.
// An empty keywords list returns true (matches everything).
func keywordMatch(keywords []string, banner string) bool {
	for _, kw := range keywords {
		if !strings.Contains(banner, kw) {
			return false
		}
	}
	return true
}

// computeConfidence calculates the confidence score based on base confidence and available fields.
func computeConfidence(base float64, version, product, osHint string) float64 {
	c := base
	if product != "" && version != "" && osHint != "" {
		c += 0.05
	} else if product != "" && version != "" {
		// base already accounts for this
	} else if product != "" {
		c -= 0.15
	}
	if c > 1.0 {
		c = 1.0
	}
	if c < 0.0 {
		c = 0.0
	}
	return c
}
