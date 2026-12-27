package extproc

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/ma-sharifi/x-data-classification-envoy-filter/internal/policy"
)

const maxLine = 64 * 1024

var knownMethods = []string{"GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE", "CONNECT"}

// Logger writes one JSON line per exchange. Raw input only reaches the line through the Redactor; what
// cannot be parsed or matched to the OpenAPI document is described, never printed.
type Logger struct {
	Spec     *policy.Spec
	Redactor *policy.Redactor
	// Write receives one line, including the line break. It is called concurrently.
	Write func(line []byte)
}

type entry struct {
	Time       time.Time `json:"ts"`
	Method     string    `json:"method"`
	Route      string    `json:"route"`
	Operation  string    `json:"operation,omitempty"`
	Status     int       `json:"status,omitempty"`
	DurationMs int64     `json:"durationMs"`
	Complete   bool      `json:"complete"`
	Request    parts     `json:"request"`
	Response   parts     `json:"response"`
}

type parts struct {
	Path      map[string]any `json:"path,omitempty"`
	Query     map[string]any `json:"query,omitempty"`
	Cookies   map[string]any `json:"cookies,omitempty"`
	Headers   map[string]any `json:"headers,omitempty"`
	Body      any            `json:"body,omitempty"`
	BodyBytes *int           `json:"bodyBytes,omitempty"` // only for calls that match no operation
}

type omitted struct {
	Reason string `json:"_omitted"`
	Bytes  int    `json:"bytes"`
}

func (l *Logger) log(x *exchange) {
	defer func() {
		// The panic value is dropped, because it could quote the input.
		if recover() != nil {
			l.Write([]byte(`{"ts":"` + time.Now().UTC().Format(time.RFC3339Nano) + `","error":"could not render"}` + "\n"))
		}
	}()
	l.Write(l.render(x))
}

func (l *Logger) render(x *exchange) []byte {
	method := x.request.header(":method")
	path, query, _ := strings.Cut(x.request.header(":path"), "?")
	status := x.response.header(":status")
	operation, pathValues := l.Spec.Match(method, path)

	line := entry{
		Time:       time.Now().UTC(),
		Method:     method,
		Route:      "unmatched",
		DurationMs: time.Since(x.startedAt).Milliseconds(),
		Complete:   x.request.ended && x.response.ended,
	}
	if !slices.Contains(knownMethods, method) {
		line.Method = "OTHER"
	}
	line.Status, _ = strconv.Atoi(status)
	if operation == nil {
		line.Request.BodyBytes = &x.request.bodyBytes
		line.Response.BodyBytes = &x.response.bodyBytes
		return encode(line)
	}
	line.Route = operation.Template
	line.Operation = operation.ID

	pathParameters := map[string]any{}
	for name, value := range pathValues {
		pathParameters[name] = decode(value, url.PathUnescape)
	}
	line.Request = parts{
		Path:    l.Redactor.Parameters(operation, "path", pathParameters),
		Query:   l.Redactor.Parameters(operation, "query", form(query)),
		Cookies: l.Redactor.Parameters(operation, "cookie", cookies(x.request.headers["cookie"])),
		Headers: l.Redactor.Parameters(operation, "header", regular(x.request.headers)),
		Body: body(&x.request, func(contentType string, value any) any {
			return l.Redactor.RequestBody(operation, contentType, value)
		}),
	}
	if line.Status != 0 {
		line.Response = parts{
			Headers: l.Redactor.ResponseHeaders(operation, status, regular(x.response.headers)),
			Body: body(&x.response, func(contentType string, value any) any {
				return l.Redactor.ResponseBody(operation, status, contentType, value)
			}),
		}
	}

	rendered := encode(line)
	if len(rendered) > maxLine {
		line.Request = parts{Body: omitted{"line too long", x.request.bodyBytes}}
		line.Response = parts{Body: omitted{"line too long", x.response.bodyBytes}}
		rendered = encode(line)
	}
	return rendered
}

func encode(line entry) []byte {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(line); err != nil {
		panic(err)
	}
	return out.Bytes()
}

func body(m *message, redaction func(contentType string, value any) any) any {
	switch encoding := m.headers["content-encoding"]; {
	case m.bodyBytes == 0:
		return nil
	case m.tooLarge():
		return omitted{"too large", m.bodyBytes}
	case !m.ended:
		return omitted{"incomplete", m.bodyBytes}
	case encoding != nil && encoding != "identity":
		return omitted{"encoded", m.bodyBytes}
	}
	contentType := m.header("content-type")
	mediaType, _, _ := strings.Cut(contentType, ";")
	mediaType = strings.ToLower(strings.TrimSpace(mediaType))
	switch {
	case strings.HasSuffix(mediaType, "/json"), strings.HasSuffix(mediaType, "+json"):
		value, err := parseJSON(m.body)
		if err != nil {
			return omitted{"malformed", m.bodyBytes}
		}
		return redaction(contentType, value)
	case mediaType == "application/x-www-form-urlencoded":
		return redaction(contentType, form(string(m.body)))
	}
	return omitted{"unsupported type", m.bodyBytes}
}

func parseJSON(raw []byte) (any, error) {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return value, nil
}

// regular leaves out Envoy's pseudo headers, and the cookies, which are handled one by one.
func regular(all map[string]any) map[string]any {
	out := map[string]any{}
	for name, value := range all {
		if name != "cookie" && !strings.HasPrefix(name, ":") {
			out[name] = value
		}
	}
	return out
}

// form parses a query string or form body. Unlike url.ParseQuery it keeps malformed pairs, so that they
// are counted.
func form(raw string) map[string]any {
	out := map[string]any{}
	for pair := range strings.SplitSeq(raw, "&") {
		if pair != "" {
			name, value, _ := strings.Cut(pair, "=")
			add(out, decode(name, url.QueryUnescape), decode(value, url.QueryUnescape))
		}
	}
	return out
}

// cookies accepts one header or, as HTTP/2 allows, several.
func cookies(header any) map[string]any {
	lines, repeated := header.([]any)
	if !repeated {
		lines = []any{header}
	}
	out := map[string]any{}
	for _, line := range lines {
		text, _ := line.(string)
		for pair := range strings.SplitSeq(text, ";") {
			if pair = strings.TrimSpace(pair); pair != "" {
				name, value, _ := strings.Cut(pair, "=")
				add(out, strings.TrimSpace(name), strings.TrimSpace(value))
			}
		}
	}
	return out
}

func decode(value string, unescape func(string) (string, error)) string {
	if decoded, err := unescape(value); err == nil {
		return decoded
	}
	return value
}
