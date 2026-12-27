package io.xdataclassification.filter;

import com.google.protobuf.ByteString;
import io.envoyproxy.envoy.config.core.v3.HeaderMap;
import io.envoyproxy.envoy.config.core.v3.HeaderValue;
import io.envoyproxy.envoy.service.ext_proc.v3.ExternalProcessorGrpc;
import io.envoyproxy.envoy.service.ext_proc.v3.HttpBody;
import io.envoyproxy.envoy.service.ext_proc.v3.HttpHeaders;
import io.envoyproxy.envoy.service.ext_proc.v3.ProcessingRequest;
import io.envoyproxy.envoy.service.ext_proc.v3.ProcessingResponse;
import io.grpc.ManagedChannel;
import io.grpc.Server;
import io.grpc.Status;
import io.grpc.inprocess.InProcessChannelBuilder;
import io.grpc.inprocess.InProcessServerBuilder;
import io.grpc.stub.StreamObserver;
import io.xdataclassification.policy.ApiSpec;
import io.xdataclassification.policy.Masker;
import io.xdataclassification.policy.Redactor;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

class ExtProcServiceTest {

    private static final String SSN = "{\"id\":\"c-42\",\"ssn\":\"123-45-6789\"}";

    private final BlockingQueue<String> lines = new LinkedBlockingQueue<>();
    private final BlockingQueue<ProcessingResponse> replies = new LinkedBlockingQueue<>();
    private final BlockingQueue<Throwable> failures = new LinkedBlockingQueue<>();
    private Server server;
    private ManagedChannel channel;

    @BeforeEach
    void start() throws Exception {
        ApiSpec spec = ApiSpec.load(Path.of("src/test/resources/customer-api.yaml"));
        Redactor redactor = new Redactor(spec, new Masker("secret".getBytes()), List.of("Customer.id"));
        String name = InProcessServerBuilder.generateName();
        server = InProcessServerBuilder.forName(name)
                .addService(new ExtProcService(new ExchangeLogger(spec, redactor, lines::add))).build().start();
        channel = InProcessChannelBuilder.forName(name).build();
    }

    @AfterEach
    void stop() {
        channel.shutdownNow();
        server.shutdownNow();
    }

    @Test
    void answersEveryMessageWithoutChangesAndLogsOnce() throws Exception {
        StreamObserver<ProcessingRequest> envoy = open();
        envoy.onNext(requestHeaders("POST", "/customers", "application/json"));
        envoy.onNext(requestBody(SSN, true));
        envoy.onNext(responseHeaders("201", "application/json"));
        envoy.onNext(responseBody(SSN, true));
        for (int i = 0; i < 4; i++) {
            ProcessingResponse reply = replies.poll(5, TimeUnit.SECONDS);
            assertThat(reply).isNotNull();
            assertThat(reply.toString()).doesNotContain("mutation");
        }
        assertThat(lines).isEmpty();
        envoy.onCompleted();

        assertThat(line()).contains("\"status\":201", "\"complete\":true",
                "\"request\":{\"headers\":{\"_undeclared\":1},\"body\":{\"id\":\"c-42\",\"ssn\":\"***\"}}",
                "\"response\":{\"headers\":{\"_undeclared\":1},\"body\":{\"id\":\"c-42\",\"ssn\":\"***\"}}");
        assertThat(lines.poll(200, TimeUnit.MILLISECONDS)).isNull();
    }

    @Test
    void anAbortedExchangeIsLoggedAsIncomplete() throws Exception {
        StreamObserver<ProcessingRequest> envoy = open();
        envoy.onNext(requestHeaders("POST", "/customers", "application/json"));
        envoy.onNext(requestBody(SSN, true));
        assertThat(replies.poll(5, TimeUnit.SECONDS)).isNotNull();
        assertThat(replies.poll(5, TimeUnit.SECONDS)).isNotNull();
        envoy.onError(Status.CANCELLED.asException());

        assertThat(line()).contains("\"complete\":false", "\"ssn\":\"***\"");
    }

    @Test
    void neverPrintsABodyItCannotRead() throws Exception {
        assertThat(post("application/json", SSN + "x", true)).contains("\"_omitted\":\"malformed\"");
        assertThat(post("application/json", "{\"ssn\":\"123-45-6789", false)).contains("\"_omitted\":\"incomplete\"");
        assertThat(post("application/json", SSN + " ".repeat(Exchange.MAX_BODY), true))
                .contains("\"_omitted\":\"too large\"");
        assertThat(post("text/plain", SSN, true)).contains("\"_omitted\":\"unsupported type\"");
        assertThat(post("", SSN, true)).contains("\"_omitted\":\"unsupported type\"");
    }

    @Test
    void putsAStreamedBodyBackTogether() throws Exception {
        StreamObserver<ProcessingRequest> envoy = open();
        envoy.onNext(requestHeaders("POST", "/customers", "application/json"));
        envoy.onNext(requestBody(SSN.substring(0, 20), false));
        envoy.onNext(requestBody(SSN.substring(20), false));
        envoy.onNext(requestBody("", true));
        envoy.onCompleted();
        assertThat(line()).contains("\"body\":{\"id\":\"c-42\",\"ssn\":\"***\"}");
    }

    @Test
    void anUnknownMessageFailsAtOnce() throws Exception {
        open().onNext(ProcessingRequest.getDefaultInstance());
        assertThat(failures.poll(5, TimeUnit.SECONDS)).isNotNull();
    }

    @Test
    void anUnknownRouteIsNotPrinted() throws Exception {
        StreamObserver<ProcessingRequest> envoy = open();
        envoy.onNext(requestHeaders("ADA", "/ssn/123-45-6789?a=123-45-6789", "application/json"));
        envoy.onNext(requestBody(SSN, true));
        envoy.onCompleted();
        assertThat(line()).contains("\"method\":\"OTHER\"", "\"route\":\"unmatched\"");
    }

    private String post(String type, String body, boolean complete) throws Exception {
        StreamObserver<ProcessingRequest> envoy = open();
        envoy.onNext(requestHeaders("POST", "/customers", type));
        envoy.onNext(requestBody(body, complete));
        envoy.onCompleted();
        return line();
    }

    private String line() throws InterruptedException {
        String line = lines.poll(5, TimeUnit.SECONDS);
        assertThat(line).isNotNull().doesNotContain("123-45-6789");
        return line;
    }

    private StreamObserver<ProcessingRequest> open() {
        return ExternalProcessorGrpc.newStub(channel).process(new StreamObserver<>() {
            @Override
            public void onNext(ProcessingResponse reply) {
                replies.add(reply);
            }

            @Override
            public void onError(Throwable failure) {
                failures.add(failure);
            }

            @Override
            public void onCompleted() {
            }
        });
    }

    private static ProcessingRequest requestHeaders(String method, String path, String type) {
        return ProcessingRequest.newBuilder().setRequestHeaders(HttpHeaders.newBuilder().setHeaders(
                headers(":method", method, ":path", path, "content-type", type))).build();
    }

    private static ProcessingRequest responseHeaders(String status, String type) {
        return ProcessingRequest.newBuilder().setResponseHeaders(HttpHeaders.newBuilder().setHeaders(
                headers(":status", status, "content-type", type))).build();
    }

    private static ProcessingRequest requestBody(String body, boolean complete) {
        return ProcessingRequest.newBuilder().setRequestBody(body(body, complete)).build();
    }

    private static ProcessingRequest responseBody(String body, boolean complete) {
        return ProcessingRequest.newBuilder().setResponseBody(body(body, complete)).build();
    }

    private static HttpBody body(String body, boolean complete) {
        return HttpBody.newBuilder().setBody(ByteString.copyFromUtf8(body)).setEndOfStream(complete).build();
    }

    private static HeaderMap headers(String... pairs) {
        HeaderMap.Builder headers = HeaderMap.newBuilder();
        for (int i = 0; i < pairs.length; i += 2) {
            headers.addHeaders(HeaderValue.newBuilder().setKey(pairs[i])
                    .setRawValue(ByteString.copyFromUtf8(pairs[i + 1])));
        }
        return headers.build();
    }
}
