package policy

import (
	"fmt"
	"slices"
	"strings"
)

const (
	undeclared = "_undeclared"
	maxDepth   = 32
	maxItems   = 100
	maxText    = 512
)

// neverSafe are credentials by definition; the safe list cannot expose them.
var neverSafe = []string{"header:authorization", "header:proxy-authorization", "header:cookie", "header:set-cookie"}

// Redactor applies the classifications to the parts of a call, in this order:
//
//  1. a classified value gets its declared masking, whatever its sensitivity;
//  2. a value on the safe list is kept as it is;
//  3. any other declared value is fully masked;
//  4. an undeclared value is only counted, because even its name comes from the caller.
//
// Values have the types that encoding/json decodes to. A nil result means there is nothing to log.
type Redactor struct {
	masker Masker
	safe   map[string]bool
}

func NewRedactor(masker Masker, safeList []string) *Redactor {
	safe := map[string]bool{}
	for _, entry := range safeList {
		if strings.HasPrefix(entry, "header:") {
			entry = strings.ToLower(entry)
		}
		safe[entry] = !slices.Contains(neverSafe, entry)
	}
	return &Redactor{masker, safe}
}

func (r *Redactor) RequestBody(o *Operation, contentType string, body any) any {
	return r.body(o.request.definitions(contentType), o.ID+".request", body)
}

func (r *Redactor) ResponseBody(o *Operation, status, contentType string, body any) any {
	return r.body(o.response(status).content.definitions(contentType), o.ID+".response", body)
}

// Parameters redacts the values found in "path", "query", "header" or "cookie". Header names must be in
// lower case.
func (r *Redactor) Parameters(o *Operation, in string, values map[string]any) map[string]any {
	return r.named(o.parameters, in, values)
}

func (r *Redactor) ResponseHeaders(o *Operation, status string, values map[string]any) map[string]any {
	return r.named(o.response(status).headers, "header", values)
}

func (r *Redactor) body(definitions []definition, location string, body any) any {
	redacted, _ := r.redact(definitions, []string{location}, body, 0)
	return redacted
}

func (r *Redactor) named(declared map[string][]definition, in string, values map[string]any) map[string]any {
	out := map[string]any{}
	unknown := 0
	for name, value := range values {
		location := in + ":" + name
		definitions, ok := declared[location]
		if !ok && !r.safe[location] {
			unknown++
			continue
		}
		if redacted, ok := r.redact(definitions, []string{location}, value, 0); ok {
			out[name] = redacted
		}
	}
	if unknown > 0 {
		out[undeclared] = unknown
	}
	return out
}

// redact gets every schema that describes the value, already expanded, and the names under which the safe
// list may allow it; all of them must be listed. It returns false if the value must be left out.
func (r *Redactor) redact(definitions []definition, locations []string, value any, depth int) (any, bool) {
	var maskings []masking
	for _, d := range definitions {
		if d.schema.masking != nil {
			maskings = append(maskings, *d.schema.masking)
		}
	}
	if m, ok := strictest(maskings); ok {
		return r.mask(value, m, depth)
	}
	if depth > maxDepth {
		return mask, true
	}
	switch value := value.(type) {
	case nil:
		return nil, true
	case map[string]any:
		return r.redactObject(definitions, value, depth), true
	case []any:
		items := itemsOf(definitions)
		return eachItem(value, func(item any) (any, bool) {
			return r.redact(items, locations, item, depth+1)
		}), true
	}
	if slices.ContainsFunc(locations, func(location string) bool { return !r.safe[location] }) {
		return mask, true
	}
	if s := []rune(fmt.Sprint(value)); len(s) > maxText {
		return string(s[:maxText]) + "…", true
	}
	return value, true
}

func (r *Redactor) redactObject(definitions []definition, value map[string]any, depth int) map[string]any {
	out := map[string]any{}
	unknown := 0
	for name, item := range value {
		declared := propertyOf(definitions, name)
		if len(declared) == 0 {
			unknown++
			continue
		}
		locations := make([]string, len(declared))
		for i, d := range declared {
			locations[i] = d.location
		}
		if redacted, ok := r.redact(expand(declared), locations, item, depth+1); ok {
			out[name] = redacted
		}
	}
	if unknown > 0 {
		out[undeclared] = unknown
	}
	return out
}

// mask treats a classified list item by item; a classified object collapses into one full mask.
func (r *Redactor) mask(value any, m masking, depth int) (any, bool) {
	if m.strategy == remove {
		return nil, false
	}
	switch value := value.(type) {
	case nil:
		return nil, true
	case map[string]any:
		return mask, true
	case []any:
		if depth > maxDepth {
			return mask, true
		}
		return eachItem(value, func(item any) (any, bool) { return r.mask(item, m, depth+1) }), true
	default:
		return r.masker.apply(fmt.Sprint(value), m), true
	}
}

func eachItem(items []any, redaction func(any) (any, bool)) []any {
	out := []any{}
	for _, item := range items[:min(len(items), maxItems)] {
		if redacted, ok := redaction(item); ok {
			out = append(out, redacted)
		}
	}
	if more := len(items) - maxItems; more > 0 {
		out = append(out, fmt.Sprintf("… %d more", more))
	}
	return out
}
