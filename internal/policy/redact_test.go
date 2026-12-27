package policy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

const jsonType = "application/json; charset=utf-8"

func load(t *testing.T, file string) *Spec {
	t.Helper()
	spec, err := LoadSpec(file)
	if err != nil {
		t.Fatal(err)
	}
	return spec
}

func match(t *testing.T, spec *Spec, method, path string) *Operation {
	t.Helper()
	operation, _ := spec.Match(method, path)
	if operation == nil {
		t.Fatalf("%s %s matches nothing", method, path)
	}
	return operation
}

func render(t *testing.T, value any) string {
	t.Helper()
	out, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func decodeJSON(t *testing.T, text string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func customer(t *testing.T, body string, safe ...string) string {
	t.Helper()
	create := match(t, load(t, "testdata/customer-api.yaml"), "POST", "/customers")
	return render(t, NewRedactor(masker, safe).RequestBody(create, jsonType, decodeJSON(t, body)))
}

func dog(t *testing.T, body string, safe ...string) string {
	t.Helper()
	get := match(t, load(t, "testdata/tricky-api.yaml"), "GET", "/v1/things/7")
	return render(t, NewRedactor(masker, safe).ResponseBody(get, "200", jsonType, decodeJSON(t, body)))
}

func TestBodies(t *testing.T) {
	for name, test := range map[string]struct {
		redact     func(*testing.T, string, ...string) string
		body, want string
		safe       []string
	}{
		"classified is masked, safe is readable and the rest is hidden": {
			customer,
			`{"id":"c-42","email":"ada@example.com","password":"hunter2","fullName":"Ada",
			  "address":{"street":"Dam 1","city":"Amsterdam"},"new@field.com":"x"}`,
			`{"_undeclared":1,"address":{"city":"Amsterdam","street":"***"},"email":"a***@example.com","fullName":"***","id":"c-42"}`,
			[]string{"Customer.id", "Address.city"},
		},
		"neither the safe list nor public sensitivity overrides a classification": {
			customer, `{"displayName":"Ada Lovelace"}`, `{"displayName":"Ada ********"}`, []string{"Customer.displayName"},
		},
		"a safe field only exposes plain values": {
			customer, `{"id":{"ssn":"123"}}`, `{"id":{"_undeclared":1}}`, []string{"Customer.id"},
		},
		"an unexpected shape is still masked": {
			customer,
			`{"ssn":{"a":"123"},"email":["ada@example.com"],"address":"Dam 1","id":null}`,
			`{"address":"***","email":["a***@example.com"],"id":null,"ssn":"***"}`,
			nil,
		},
		"an undeclared list":   {customer, `[{"id":"c-42"}]`, `[{"_undeclared":1}]`, nil},
		"an undeclared scalar": {customer, `"text"`, `"***"`, nil},
		"the strictest of several schemas wins": {
			dog, `{"name":"Rex","chip":"12345678","owner":"987","either":"12345678"}`,
			`{"chip":"****5678","name":"Rex","owner":"***"}`, []string{"Animal.name", "Animal.chip"},
		},
		"a classified object collapses and an invalid annotation masks fully": {
			dog, `{"vet":{"name":"Dr. Who"},"broken":"12345678"}`,
			`{"broken":"***","vet":"***"}`, []string{"getThing.response.broken"},
		},
		"recursive schemas": {
			dog, `{"parent":{"parent":{"chip":"12345678"}}}`, `{"parent":{"parent":{"chip":"****5678"}}}`, nil,
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := test.redact(t, test.body, test.safe...); got != test.want {
				t.Errorf("got  %s\nwant %s", got, test.want)
			}
		})
	}
}

func TestLimits(t *testing.T) {
	deep := strings.Repeat(`{"parent":`, 100) + `{"name":"Rex"}` + strings.Repeat("}", 100)
	if got := dog(t, deep, "Animal.name"); strings.Contains(got, "Rex") {
		t.Errorf("no depth limit: %s", got)
	}
	if got := dog(t, `{"tags":["x"`+strings.Repeat(`,"x"`, 149)+`]}`); !strings.Contains(got, "… 50 more") {
		t.Errorf("no item limit: %s", got)
	}
	if got := customer(t, `{"id":"`+strings.Repeat("é", 600)+`"}`, "Customer.id"); strings.Count(got, "é") != 512 {
		t.Errorf("no text limit: %s", got)
	}
}

func TestInvalidAnnotationIsReported(t *testing.T) {
	problems := load(t, "testdata/tricky-api.yaml").Problems
	if len(problems) != 1 || !strings.Contains(problems[0], "broken") {
		t.Errorf("problems = %v", problems)
	}
}

func TestParameters(t *testing.T) {
	find := match(t, load(t, "testdata/customer-api.yaml"), "GET", "/customers")
	r := NewRedactor(masker, []string{"query:limit", "header:Authorization", "header:User-Agent"})

	query := render(t, r.Parameters(find, "query", map[string]any{"email": "ada@example.com", "limit": "5", "q": "ada"}))
	if !regexp.MustCompile(`^{"_undeclared":1,"email":"tok_\w{16}","limit":"5"}$`).MatchString(query) {
		t.Errorf("query = %s", query)
	}
	headers := render(t, r.Parameters(find, "header", map[string]any{"authorization": "Bearer x", "user-agent": "curl"}))
	if headers != `{"_undeclared":1,"user-agent":"curl"}` {
		t.Errorf("headers = %s", headers)
	}
}

func TestClassificationIsFoundThroughAReferenceAndInAResponseHeader(t *testing.T) {
	get := match(t, load(t, "testdata/tricky-api.yaml"), "GET", "/v1/things/123")
	r := NewRedactor(masker, []string{"path:id", "header:x-owner"})
	if got := render(t, r.Parameters(get, "path", map[string]any{"id": "123"})); got != `{"id":"***"}` {
		t.Errorf("path = %s", got)
	}
	if got := render(t, r.ResponseHeaders(get, "200", map[string]any{"x-owner": "Ada"})); got != `{"x-owner":"***"}` {
		t.Errorf("headers = %s", got)
	}
}

func TestMatch(t *testing.T) {
	spec := load(t, "testdata/tricky-api.yaml")
	if got := match(t, spec, "GET", "/v1/things/me").ID; got != "getMe" {
		t.Errorf("the concrete path lost to %s", got)
	}
	if _, values := spec.Match("GET", "/v1/things/7"); values["id"] != "7" {
		t.Errorf("path values = %v", values)
	}
	for _, call := range [][2]string{{"GET", "/things/7"}, {"DELETE", "/v1/things/7"}, {"GET", "/v1/things/7/x"}} {
		if operation, _ := spec.Match(call[0], call[1]); operation != nil {
			t.Errorf("%v matches %s", call, operation.ID)
		}
	}
}

func TestServerURLsMayContainVariables(t *testing.T) {
	for _, url := range []string{"https://{region}.example.com/v1", "{baseUrl}/v1", "/v1", "https://a.com/{version}/"} {
		spec := load(t, variant(t, "https://example.com/v1/", "'"+url+"'"))
		match(t, spec, "GET", "/v1/things/7")
	}
}

func TestBrokenReferencesAreRejected(t *testing.T) {
	for _, ref := range []string{"#/components/schemas/Missing", "other.yaml#/Animal"} {
		if _, err := LoadSpec(variant(t, "#/components/schemas/Animal", ref)); err == nil {
			t.Errorf("%s was accepted", ref)
		}
	}
}

// variant writes a changed copy of the tricky document.
func variant(t *testing.T, old, replacement string) string {
	t.Helper()
	document, err := os.ReadFile("testdata/tricky-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "api.yaml")
	if err := os.WriteFile(file, []byte(strings.Replace(string(document), old, replacement, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}
