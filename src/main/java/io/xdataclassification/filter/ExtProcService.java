package io.xdataclassification.filter;

import io.envoyproxy.envoy.service.ext_proc.v3.BodyResponse;
import io.envoyproxy.envoy.service.ext_proc.v3.ExternalProcessorGrpc;
import io.envoyproxy.envoy.service.ext_proc.v3.HeadersResponse;
import io.envoyproxy.envoy.service.ext_proc.v3.ProcessingRequest;
import io.envoyproxy.envoy.service.ext_proc.v3.ProcessingResponse;
import io.envoyproxy.envoy.service.ext_proc.v3.TrailersResponse;
import io.grpc.Status;
import io.grpc.stub.StreamObserver;

/**
 * Envoy opens one stream per HTTP exchange. Every message is answered at once with "continue, unchanged";
 * redaction and logging happen after the stream has ended, so they add nothing to the caller's latency.
 */
final class ExtProcService extends ExternalProcessorGrpc.ExternalProcessorImplBase {

    private final ExchangeLogger logger;

    ExtProcService(ExchangeLogger logger) {
        this.logger = logger;
    }

    @Override
    public StreamObserver<ProcessingRequest> process(StreamObserver<ProcessingResponse> envoy) {
        Exchange exchange = new Exchange();
        return new StreamObserver<>() {

            @Override
            public void onNext(ProcessingRequest message) {
                ProcessingResponse.Builder reply = ProcessingResponse.newBuilder();
                switch (message.getRequestCase()) {
                    case REQUEST_HEADERS -> {
                        exchange.request.onHeaders(message.getRequestHeaders());
                        reply.setRequestHeaders(HeadersResponse.getDefaultInstance());
                    }
                    case REQUEST_BODY -> {
                        exchange.request.onBody(message.getRequestBody());
                        reply.setRequestBody(BodyResponse.getDefaultInstance());
                    }
                    case RESPONSE_HEADERS -> {
                        exchange.response.onHeaders(message.getResponseHeaders());
                        reply.setResponseHeaders(HeadersResponse.getDefaultInstance());
                    }
                    case RESPONSE_BODY -> {
                        exchange.response.onBody(message.getResponseBody());
                        reply.setResponseBody(BodyResponse.getDefaultInstance());
                    }
                    case REQUEST_TRAILERS -> {
                        exchange.request.ended = true;
                        reply.setRequestTrailers(TrailersResponse.getDefaultInstance());
                    }
                    case RESPONSE_TRAILERS -> {
                        exchange.response.ended = true;
                        reply.setResponseTrailers(TrailersResponse.getDefaultInstance());
                    }
                    default -> {
                        // Fail at once instead of letting Envoy wait for its message timeout.
                        envoy.onError(Status.INVALID_ARGUMENT.asRuntimeException());
                        return;
                    }
                }
                envoy.onNext(reply.build());
            }

            @Override
            public void onCompleted() {
                try {
                    envoy.onCompleted();
                } finally {
                    logger.log(exchange);
                }
            }

            /** The caller or Envoy gave up. What was seen until then is still logged. */
            @Override
            public void onError(Throwable cancelled) {
                logger.log(exchange);
            }
        };
    }
}
