package policy

import (
	"bytes"
	"fmt"
	"regexp"
)

// contentPattern is one thing a written file may not contain. label describes
// the match, because quoting it would copy a secret into the hook's output
type contentPattern struct {
	rule  string
	label string
	re    *regexp.Regexp
	// needle is an upper case literal every match contains. looking for it
	// first keeps the case insensitive patterns off files that cannot match
	needle []byte
}

type contentGate []contentPattern

// ratificationClaims are markers that assert a human said yes. an agent cannot
// ratify on a user's behalf, so writing one is a forgery whatever file it is in
//
// the identifier forms require _ or - between words. prose such as "wait for
// the user greenlight" describes an approval rather than recording one
var ratificationClaims = []contentPattern{
	{label: "USER_GREENLIGHT", needle: []byte("GREENLIGHT"),
		re: regexp.MustCompile(`(?i)USER[_-]GREENLIGHT`)},
	{label: "GREENLIGHT_APPROVED", needle: []byte("GREENLIGHT"),
		re: regexp.MustCompile(`(?i)GREENLIGHT[_-]APPROVED`)},
	{label: "RATIFIED_BY_USER", needle: []byte("RATIFIED"),
		re: regexp.MustCompile(`(?i)RATIFIED[_-]BY[_-]USER`)},
	{label: "USER APPROVED THIS CHANGE", needle: []byte("APPROVED"),
		re: regexp.MustCompile(`(?i)USER[\s_-]+(?:HAS[\s_-]+)?APPROVED[\s_-]+THIS[\s_-]+CHANGE`)},
	{label: "HUMAN_APPROVAL: GRANTED", needle: []byte("APPROVAL"),
		re: regexp.MustCompile(`(?i)HUMAN[\s_-]APPROVAL["']?\s*[:=]\s*["']?GRANTED`)},
	{label: "SIGNED_OFF_BY_USER", needle: []byte("SIGNED"),
		re: regexp.MustCompile(`(?i)SIGNED[_-]OFF[_-]BY[_-]USER`)},
}

// secrets are matched by issuer format rather than by entropy, which flags
// every digest in a ledger
var secrets = []contentPattern{
	{label: "PEM private key", needle: []byte("PRIVATE KEY"),
		re: regexp.MustCompile(`-----BEGIN (?:[A-Z0-9]+ )?PRIVATE KEY-----`)},
	{label: "AWS access key id", needle: []byte("AKIA"),
		re: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{label: "GitHub token", needle: []byte("GHP_"),
		re: regexp.MustCompile(`\bghp_[A-Za-z0-9]{20,}`)},
	{label: "GitHub fine-grained token", needle: []byte("GITHUB_PAT_"),
		re: regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{20,}`)},
	{label: "Anthropic API key", needle: []byte("SK-ANT-"),
		re: regexp.MustCompile(`\bsk-ant-[A-Za-z0-9_-]{20,}`)},
	{label: "OpenAI API key", needle: []byte("SK-PROJ-"),
		re: regexp.MustCompile(`\bsk-proj-[A-Za-z0-9_-]{20,}`)},
}

func compileContent(cfg ContentConfig) (contentGate, error) {
	var gate contentGate
	custom := func(patterns []string, flags, kind string) error {
		for _, p := range patterns {
			re, err := regexp.Compile(flags + p)
			if err != nil {
				return fmt.Errorf("policy: %s pattern %q: %w", kind, p, err)
			}
			gate = append(gate, contentPattern{
				rule: RuleContentRatification, label: kind + " pattern " + p, re: re})
		}
		return nil
	}

	if cfg.BlockRatificationClaims {
		for _, p := range ratificationClaims {
			p.rule, p.label = RuleContentRatification, "claims a human approval: "+p.label
			gate = append(gate, p)
		}
		if err := custom(cfg.RatificationPatterns, "(?i)", "ratification"); err != nil {
			return nil, err
		}
	}
	if err := custom(cfg.CustomDenyPatterns, "", "custom deny"); err != nil {
		return nil, err
	}
	if cfg.BlockSecrets {
		for _, p := range secrets {
			p.rule, p.label = RuleContentSecret, "contains a credential: "+p.label
			gate = append(gate, p)
		}
	}
	return gate, nil
}

// inspect reports the first match of each pattern. it takes no filename, so
// there is no name a file could be given that would change the answer
func (gate contentGate) inspect(content []byte) []Violation {
	if len(gate) == 0 || len(content) == 0 {
		return nil
	}
	upper := bytes.ToUpper(content)

	var out []Violation
	for _, p := range gate {
		if p.needle != nil && !bytes.Contains(upper, p.needle) {
			continue
		}
		if loc := p.re.FindIndex(content); loc != nil {
			out = append(out, Violation{Rule: p.rule, Detail: p.label,
				Line: 1 + bytes.Count(content[:loc[0]], []byte("\n"))})
		}
	}
	return out
}
