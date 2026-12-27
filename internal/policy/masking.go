// Package policy decides what may be logged of an HTTP exchange, based on the x-data-classification
// annotations in an OpenAPI document.
package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	extension   = "x-data-classification"
	mask        = "***"
	keep        = 4
	maxMaskRun  = 32
	digestChars = 16
)

// strategy values are ordered strictest first, which is what strictest relies on.
type strategy int

const (
	remove strategy = iota
	full
	tokenize
	hash
	partial
	replace
)

// masking is the masking part of one x-data-classification annotation. It is comparable, so equal
// declarations can be recognised.
type masking struct {
	strategy    strategy
	maskChar    string
	keepFirst   bool   // partial: keep the first four characters instead of the last four
	pattern     string // regex
	replacement string // regex, in the syntax of package regexp
}

var fullMask = masking{strategy: full, maskChar: "*"}

var (
	categories    = []string{"PII", "financial", "government-id", "health", "secret", "credential", "contact", "other"}
	sensitivities = []string{"public", "internal", "confidential", "restricted"}
	groupRef      = regexp.MustCompile(`\$(\$|\d)`)
)

func parseMasking(annotation any) (masking, error) {
	node := object(annotation)
	if !slices.Contains(categories, text(node["category"])) {
		return masking{}, errors.New("missing or unknown category")
	}
	if s, ok := node["sensitivity"]; ok && !slices.Contains(sensitivities, text(s)) {
		return masking{}, errors.New("unknown sensitivity")
	}
	declared := object(node["masking"])
	m := masking{maskChar: "*"}
	if c, ok := declared["maskChar"]; ok {
		m.maskChar = text(c)
		if utf8.RuneCountInString(m.maskChar) != 1 {
			return masking{}, errors.New("maskChar must be one character")
		}
	}

	switch text(declared["strategy"]) {
	case "full":
		m.strategy = full
	case "partial":
		m.strategy = partial
		switch text(declared["keep"]) {
		case "last-4":
		case "first-4":
			m.keepFirst = true
		default:
			return masking{}, errors.New("keep must be last-4 or first-4")
		}
	case "regex":
		m.strategy = replace
		pattern, hasPattern := declared["pattern"].(string)
		replacement, hasReplacement := declared["replacement"].(string)
		if !hasPattern || !hasReplacement {
			return masking{}, errors.New("regex needs pattern and replacement")
		}
		compiled, err := regexp.Compile(pattern)
		if err != nil {
			return masking{}, err
		}
		if m.replacement, err = goReplacement(replacement, compiled.NumSubexp()); err != nil {
			return masking{}, err
		}
		m.pattern = pattern
	case "hash":
		m.strategy = hash
		if a, ok := declared["algorithm"]; ok && text(a) != "sha256" {
			return masking{}, errors.New("only sha256 is supported")
		}
	case "remove":
		m.strategy = remove
	case "tokenize":
		m.strategy = tokenize
	default:
		return masking{}, errors.New("missing or unknown masking strategy")
	}
	return m, nil
}

// goReplacement translates $1 to ${1}: Go would read the usual "$1abc" as a group named "1abc".
func goReplacement(replacement string, groups int) (string, error) {
	var out strings.Builder
	end := 0
	for _, at := range groupRef.FindAllStringIndex(replacement, -1) {
		out.WriteString(strings.ReplaceAll(replacement[end:at[0]], "$", "$$"))
		ref := replacement[at[0]+1 : at[1]]
		if group, err := strconv.Atoi(ref); err != nil {
			out.WriteString("$$")
		} else if group > groups {
			return "", fmt.Errorf("replacement refers to group %d, which the pattern does not have", group)
		} else {
			out.WriteString("${" + ref + "}")
		}
		end = at[1]
	}
	out.WriteString(strings.ReplaceAll(replacement[end:], "$", "$$"))
	return out.String(), nil
}

// strictest picks one masking for a value that several schemas describe (allOf, oneOf, a $ref with
// siblings). Two different ones of equal rank become a full mask.
func strictest(candidates []masking) (result masking, found bool) {
	for _, next := range candidates {
		switch {
		case !found || next.strategy < result.strategy:
			result, found = next, true
		case next.strategy == result.strategy && next != result && next.strategy != remove:
			result = fullMask
		}
	}
	return result, found
}

// Masker turns one sensitive value into its loggable form.
type Masker struct {
	TokenSecret []byte
}

// apply handles every strategy except remove, which has no replacement value.
func (k Masker) apply(value string, m masking) string {
	masked := strings.Repeat(m.maskChar, len(mask))
	switch m.strategy {
	case partial:
		runes := []rune(value)
		if len(runes) <= keep {
			return masked
		}
		run := strings.Repeat(m.maskChar, min(len(runes)-keep, maxMaskRun))
		if m.keepFirst {
			return string(runes[:keep]) + run
		}
		return run + string(runes[len(runes)-keep:])
	case replace:
		// A pattern that does not match would leave the raw value in place, so that case is masked.
		// Package regexp runs in linear time, so the caller's input cannot stall the filter.
		if replaced := regexp.MustCompile(m.pattern).ReplaceAllString(value, m.replacement); replaced != value {
			return replaced
		}
		return masked
	case hash:
		sum := sha256.Sum256([]byte(value))
		return "sha256:" + hex.EncodeToString(sum[:])[:digestChars]
	case tokenize:
		mac := hmac.New(sha256.New, k.TokenSecret)
		mac.Write([]byte(value))
		return "tok_" + hex.EncodeToString(mac.Sum(nil))[:digestChars]
	default:
		return masked
	}
}
