package extproc

import (
	"sync/atomic"
	"time"

	extprocv3 "github.com/envoyproxy/go-control-plane/envoy/service/ext_proc/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Server implements Envoy's external processor. Envoy opens one stream per HTTP exchange. Every message is
// answered at once with "continue, unchanged"; redaction and logging happen after Envoy has ended the
// stream, so they add nothing to the caller's latency.
type Server struct {
	extprocv3.UnimplementedExternalProcessorServer
	Logger *Logger
	active atomic.Int64
}

// maxExchanges bounds the memory for exchanges in progress, each of which can hold two bodies of maxBody.
// Envoy lets the calls above it through and counts them as not logged.
const maxExchanges = 1000

func (s *Server) Process(stream extprocv3.ExternalProcessor_ProcessServer) error {
	defer s.active.Add(-1)
	if s.active.Add(1) > maxExchanges {
		return status.Error(codes.ResourceExhausted, "too many exchanges in progress")
	}
	x := &exchange{startedAt: time.Now()}
	defer s.Logger.log(x)
	for {
		received, err := stream.Recv()
		if err != nil {
			// The exchange is over, or the caller or Envoy gave up. What was seen until then is logged.
			return nil
		}
		reply := &extprocv3.ProcessingResponse{}
		switch part := received.Request.(type) {
		case *extprocv3.ProcessingRequest_RequestHeaders:
			x.request.onHeaders(part.RequestHeaders)
			reply.Response = &extprocv3.ProcessingResponse_RequestHeaders{RequestHeaders: &extprocv3.HeadersResponse{}}
		case *extprocv3.ProcessingRequest_RequestBody:
			x.request.onBody(part.RequestBody)
			reply.Response = &extprocv3.ProcessingResponse_RequestBody{RequestBody: &extprocv3.BodyResponse{}}
		case *extprocv3.ProcessingRequest_RequestTrailers:
			x.request.ended = true
			reply.Response = &extprocv3.ProcessingResponse_RequestTrailers{RequestTrailers: &extprocv3.TrailersResponse{}}
		case *extprocv3.ProcessingRequest_ResponseHeaders:
			x.response.onHeaders(part.ResponseHeaders)
			reply.Response = &extprocv3.ProcessingResponse_ResponseHeaders{ResponseHeaders: &extprocv3.HeadersResponse{}}
		case *extprocv3.ProcessingRequest_ResponseBody:
			x.response.onBody(part.ResponseBody)
			reply.Response = &extprocv3.ProcessingResponse_ResponseBody{ResponseBody: &extprocv3.BodyResponse{}}
		case *extprocv3.ProcessingRequest_ResponseTrailers:
			x.response.ended = true
			reply.Response = &extprocv3.ProcessingResponse_ResponseTrailers{ResponseTrailers: &extprocv3.TrailersResponse{}}
		default:
			// Fail at once instead of letting Envoy wait for its message timeout.
			return status.Error(codes.InvalidArgument, "unknown message")
		}
		if err := stream.Send(reply); err != nil {
			return err
		}
	}
}
