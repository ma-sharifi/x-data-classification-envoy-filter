package io.xdataclassification.filter;

import com.google.protobuf.ByteString;
import io.envoyproxy.envoy.config.core.v3.HeaderMap;
import io.envoyproxy.envoy.service.ext_proc.v3.HttpBody;
import io.envoyproxy.envoy.service.ext_proc.v3.HttpHeaders;

/** Raw parts of one HTTP exchange, as Envoy delivered them. Has no toString() on purpose. */
final class Exchange {

    /** A longer body is counted but not kept, and is logged without its content. */
    static final int MAX_BODY = 256 * 1024;

    static final class Message {
        HeaderMap headers = HeaderMap.getDefaultInstance();
        ByteString body = ByteString.EMPTY;
        long bodyBytes;
        boolean ended;

        void onHeaders(HttpHeaders received) {
            headers = received.getHeaders();
            ended = received.getEndOfStream();
        }

        /** Envoy streams a body in chunks. */
        void onBody(HttpBody chunk) {
            bodyBytes += chunk.getBody().size();
            body = tooLarge() ? ByteString.EMPTY : body.concat(chunk.getBody());
            ended = chunk.getEndOfStream();
        }

        boolean tooLarge() {
            return bodyBytes > MAX_BODY;
        }
    }

    final long startedAt = System.nanoTime();
    final Message request = new Message();
    final Message response = new Message();
}
