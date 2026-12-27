package policy

import (
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

var masker = Masker{TokenSecret: []byte("secret")}

func parse(t *testing.T, annotation string) (masking, error) {
	t.Helper()
	var node any
	if err := yaml.Unmarshal([]byte(annotation), &node); err != nil {
		t.Fatal(err)
	}
	return parseMasking(node)
}

func TestApply(t *testing.T) {
	const email = `{strategy: regex, pattern: "^(.).*(@.*)$", replacement: "$1***$2"}`
	for _, test := range []struct{ masking, value, want string }{
		{"{strategy: full}", "hunter2", "***"},
		{"{strategy: full, maskChar: '#'}", "hunter2", "###"},
		{"{strategy: partial, keep: last-4}", "4111111111111234", "************1234"},
		{"{strategy: partial, keep: first-4}", "12345678", "1234****"},
		{"{strategy: partial, keep: last-4}", "1234", "***"},
		{"{strategy: partial, keep: last-4}", "éééé1234", "****1234"},
		{email, "ada@example.com", "a***@example.com"},
		{email, "no-at-sign", "***"},
		{`{strategy: regex, pattern: "^(\\d\\d).*$", replacement: "$1x$$ $a"}`, "123", "12x$ $a"},
		{"{strategy: hash}", "abc", "sha256:ba7816bf8f01cfea"},
	} {
		m, err := parse(t, "{category: PII, masking: "+test.masking+"}")
		if err != nil {
			t.Errorf("%s: %v", test.masking, err)
		} else if got := masker.apply(test.value, m); got != test.want {
			t.Errorf("%s of %q = %q, want %q", test.masking, test.value, got, test.want)
		}
	}
}

func TestTokensAreStableAndDependOnTheSecret(t *testing.T) {
	m := masking{strategy: tokenize}
	token := masker.apply("ada", m)
	if !strings.HasPrefix(token, "tok_") || token != masker.apply("ada", m) {
		t.Errorf("unstable token %q", token)
	}
	if token == (Masker{TokenSecret: []byte("other")}).apply("ada", m) {
		t.Error("the token does not depend on the secret")
	}
}

func TestInvalidAnnotations(t *testing.T) {
	for _, annotation := range []string{
		"text",
		"{masking: {strategy: full}}",
		"{category: unknown, masking: {strategy: full}}",
		"{category: PII}",
		"{category: PII, sensitivity: high, masking: {strategy: full}}",
		"{category: PII, masking: {strategy: full, maskChar: ''}}",
		"{category: PII, masking: {strategy: partial}}",
		"{category: PII, masking: {strategy: regex, pattern: a}}",
		"{category: PII, masking: {strategy: regex, pattern: '(', replacement: a}}",
		"{category: PII, masking: {strategy: regex, pattern: '(a)', replacement: $2}}",
		"{category: PII, masking: {strategy: hash, algorithm: md5}}",
	} {
		if _, err := parse(t, annotation); err == nil {
			t.Errorf("%s was accepted", annotation)
		}
	}
}
