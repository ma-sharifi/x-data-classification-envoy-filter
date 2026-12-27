package extproc

import (
	"context"
	"net"
	"strings"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/ma-sharifi/x-data-classification-envoy-filter/internal/policy"
)

const ssn = `{"id":"c-42","ssn":"123-45-6789"}`

// envoy plays Envoy's side of the protocol against a real gRPC server.
type envoy struct {
	t      *testing.T
	client extprocv3.ExternalProcessorClient
	lines  chan string
}

func start(t *testing.T) *envoy {
	t.Helper()
	spec, err := policy.LoadSpec("../policy/testdata/customer-api.yaml")
	if err != nil {
		t.Fatal(err)
	}
	e := &envoy{t: t, lines: make(chan string, 10)}
	server := grpc.NewServer()
	extprocv3.RegisterExternalProcessorServer(server, &Server{Logger: &Logger{
		Spec:     spec,
		Redactor: policy.NewRedactor(policy.Masker{TokenSecret: []byte("secret")}, []string{"Customer.id"}),
		Write:    func(line []byte) { e.lines <- string(line) },
	}})
	listener := bufconn.Listen(1 << 20)
	go server.Serve(listener)
	t.Cleanup(server.Stop)
	connection, err := grpc.NewClient("passthrough:///filter", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { connection.Close() })
	e.client = extprocv3.NewExternalProcessorClient(connection)
	return e
}

// send delivers the messages one by one and checks that each is answered without a change.
func (e *envoy) send(ctx context.Context, messages ...*extprocv3.ProcessingRequest) extprocv3.ExternalProcessor_ProcessClient {
	e.t.Helper()
	stream, err := e.client.Process(ctx)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, message := range messages {
		if err := stream.Send(message); err != nil {
			e.t.Fatal(err)
		}
		reply, err := stream.Recv()
		if err != nil {
			e.t.Fatal(err)
		}
		if text := reply.String(); strings.Contains(text, "mutation") || strings.Contains(text, "immediate") {
			e.t.Errorf("the traffic would be changed: %s", text)
		}
	}
	return stream
}

// exchange completes one exchange and returns its log line.
func (e *envoy) exchange(messages ...*extprocv3.ProcessingRequest) string {
	e.t.Helper()
	if err := e.send(e.t.Context(), messages...).CloseSend(); err != nil {
		e.t.Fatal(err)
	}
	return e.line()
}

func (e *envoy) line() string {
	e.t.Helper()
	select {
	case line := <-e.lines:
		if strings.Contains(line, "123-45-6789") {
			e.t.Errorf("leak: %s", line)
		}
		if strings.Count(line, "\n") != 1 || !strings.HasSuffix(line, "\n") {
			e.t.Errorf("not one line: %q", line)
		}
		return line
	case <-time.After(5 * time.Second):
		e.t.Fatal("nothing was logged")
		return ""
	}
}

func contains(t *testing.T, line string, wanted ...string) {
	t.Helper()
	for _, want := range wanted {
		if !strings.Contains(line, want) {
			t.Errorf("%s\ndoes not contain %s", line, want)
		}
	}
}

func headerMap(pairs ...string) *extprocv3.HttpHeaders {
	headers := &corev3.HeaderMap{}
	for i := 0; i < len(pairs); i += 2 {
		headers.Headers = append(headers.Headers, &corev3.HeaderValue{Key: pairs[i], RawValue: []byte(pairs[i+1])})
	}
	return &extprocv3.HttpHeaders{Headers: headers}
}

func requestHeaders(pairs ...string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestHeaders{RequestHeaders: headerMap(pairs...)}}
}

func post(contentType string, more ...string) *extprocv3.ProcessingRequest {
	return requestHeaders(append([]string{":method", "POST", ":path", "/customers", "content-type", contentType}, more...)...)
}

func requestBody(body string, end bool) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_RequestBody{
		RequestBody: &extprocv3.HttpBody{Body: []byte(body), EndOfStream: end}}}
}

func responseHeaders(pairs ...string) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseHeaders{ResponseHeaders: headerMap(pairs...)}}
}

func responseBody(body string, end bool) *extprocv3.ProcessingRequest {
	return &extprocv3.ProcessingRequest{Request: &extprocv3.ProcessingRequest_ResponseBody{
		ResponseBody: &extprocv3.HttpBody{Body: []byte(body), EndOfStream: end}}}
}

func TestLogsACompleteExchangeOnce(t *testing.T) {
	e := start(t)
	stream := e.send(t.Context(), post("application/json"), requestBody(ssn, true),
		responseHeaders(":status", "201", "content-type", "application/json"), responseBody(ssn, true))
	if len(e.lines) != 0 {
		t.Error("logged before the exchange was over")
	}
	stream.CloseSend()
	contains(t, e.line(), `"route":"/customers","operation":"createCustomer","status":201`, `"complete":true`,
		`"request":{"headers":{"_undeclared":1},"body":{"id":"c-42","ssn":"***"}}`,
		`"response":{"headers":{"_undeclared":1},"body":{"id":"c-42","ssn":"***"}}`)
	stream.Recv() // returns once the server has finished
	if len(e.lines) != 0 {
		t.Error("logged twice")
	}
}

func TestPutsAStreamedBodyBackTogether(t *testing.T) {
	line := start(t).exchange(post("application/json"),
		requestBody(ssn[:20], false), requestBody(ssn[20:], false), requestBody("", true))
	contains(t, line, `"body":{"id":"c-42","ssn":"***"}`)
}

func TestLogsAnAbortedExchangeAsIncomplete(t *testing.T) {
	e := start(t)
	ctx, abort := context.WithCancel(t.Context())
	e.send(ctx, post("application/json"), requestBody(ssn, true))
	abort()
	contains(t, e.line(), `"complete":false`, `"ssn":"***"`)
}

func TestNumbersKeepTheirDigits(t *testing.T) {
	line := start(t).exchange(post("application/json"), requestBody(`{"id":12345678901234567890,"cardNumber":4111111111111234}`, true))
	contains(t, line, `"id":12345678901234567890`, `"cardNumber":"************1234"`)
}

func TestReadsFormsAndCookies(t *testing.T) {
	line := start(t).exchange(
		post("application/x-www-form-urlencoded", "cookie", "session=123-45-6789; a=b", "cookie", "c=d"),
		requestBody("ssn=123-45-6789&x=%zz", true))
	contains(t, line, `"cookies":{"_undeclared":2,"session":"***"}`, `"_undeclared":1`)
}

func TestNeverPrintsABodyItCannotRead(t *testing.T) {
	for reason, messages := range map[string][]*extprocv3.ProcessingRequest{
		"malformed":        {post("application/json"), requestBody(ssn+"x", true)},
		"incomplete":       {post("application/json"), requestBody(ssn, false)},
		"too large":        {post("application/json"), requestBody(ssn, false), requestBody(strings.Repeat(" ", maxBody), true)},
		"encoded":          {post("application/json", "content-encoding", "gzip"), requestBody(ssn, true)},
		"unsupported type": {post("text/plain"), requestBody(ssn, true)},
	} {
		t.Run(reason, func(t *testing.T) {
			contains(t, start(t).exchange(messages...), `"_omitted":"`+reason+`"`)
		})
	}
}

func TestDoesNotPrintAnUnknownRoute(t *testing.T) {
	line := start(t).exchange(requestHeaders(":method", "ADA", ":path", "/ssn/123-45-6789?a=123-45-6789"), requestBody(ssn, true))
	contains(t, line, `"method":"OTHER"`, `"route":"unmatched"`, `"bodyBytes":33`)
}

func TestRefusesTooManyExchangesAtOnce(t *testing.T) {
	e := start(t)
	open := make([]extprocv3.ExternalProcessor_ProcessClient, maxExchanges)
	for i := range open {
		open[i] = e.send(t.Context(), post("application/json"))
	}
	refused, err := e.client.Process(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := refused.Recv(); status.Code(err) != codes.ResourceExhausted {
		t.Errorf("err = %v", err)
	}
	open[0].CloseSend()
	e.line()
	open[0].Recv() // returns once the slot is free
	e.exchange(post("application/json"))
}

func TestAnUnknownMessageFailsAtOnce(t *testing.T) {
	stream, err := start(t).client.Process(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	stream.Send(&extprocv3.ProcessingRequest{})
	if _, err := stream.Recv(); status.Code(err) != codes.InvalidArgument {
		t.Errorf("err = %v", err)
	}
}
