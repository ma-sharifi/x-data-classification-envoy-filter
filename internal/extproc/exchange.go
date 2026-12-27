// Package extproc is the Envoy side: it receives HTTP exchanges over the ext_proc protocol and logs them.
package extproc

import (
	"strings"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
)

// maxBody limits what is kept of a body. A longer one is counted and logged without its content.
const maxBody = 256 * 1024

// exchange holds the raw parts of one HTTP exchange, as Envoy delivered them. Never print it.
type exchange struct {
	startedAt         time.Time
	request, response message
}

type message struct {
	headers   map[string]any
	body      []byte
	bodyBytes int
	ended     bool
}

func (m *message) onHeaders(received *extprocv3.HttpHeaders) {
	m.headers = headers(received.GetHeaders())
	m.ended = received.GetEndOfStream()
}

// onBody receives one chunk; Envoy streams bodies.
func (m *message) onBody(chunk *extprocv3.HttpBody) {
	m.bodyBytes += len(chunk.GetBody())
	if m.tooLarge() {
		m.body = nil
	} else {
		m.body = append(m.body, chunk.GetBody()...)
	}
	m.ended = chunk.GetEndOfStream()
}

func (m *message) tooLarge() bool {
	return m.bodyBytes > maxBody
}

// header returns the value of a header that occurs once, or an empty string.
func (m *message) header(name string) string {
	value, _ := m.headers[name].(string)
	return value
}

func headers(received *corev3.HeaderMap) map[string]any {
	out := map[string]any{}
	for _, header := range received.GetHeaders() {
		value := header.GetValue()
		if len(header.GetRawValue()) > 0 {
			value = string(header.GetRawValue())
		}
		add(out, strings.ToLower(header.GetKey()), value)
	}
	return out
}

// add turns a repeated name into a list, so no occurrence is lost.
func add(out map[string]any, name, value string) {
	switch existing := out[name].(type) {
	case nil:
		out[name] = value
	case []any:
		out[name] = append(existing, value)
	default:
		out[name] = []any{existing, value}
	}
}
