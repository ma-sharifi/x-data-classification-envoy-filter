package io.xdataclassification.filter;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.envoyproxy.envoy.config.core.v3.HeaderMap;
import io.envoyproxy.envoy.config.core.v3.HeaderValue;
import io.xdataclassification.filter.Exchange.Message;
import io.xdataclassification.policy.ApiSpec;
import io.xdataclassification.policy.ApiSpec.Match;
import io.xdataclassification.policy.ApiSpec.Operation;
import io.xdataclassification.policy.Redactor;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;
import java.util.function.BiFunction;
import java.util.function.Consumer;

/**
 * Writes one JSON line per exchange. Raw input only reaches the line through the {@link Redactor}; what
 * cannot be parsed or matched to the OpenAPI document is described, never printed.
 */
final class ExchangeLogger {

    private static final Set<String> KNOWN_METHODS =
            Set.of("GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE", "CONNECT");
    private static final int MAX_LINE = 64 * 1024;

    private final ObjectMapper json = new ObjectMapper().enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);
    private final ApiSpec spec;
    private final Redactor redactor;
    private final Consumer<String> sink;

    ExchangeLogger(ApiSpec spec, Redactor redactor, Consumer<String> sink) {
        this.spec = spec;
        this.redactor = redactor;
        this.sink = sink;
    }

    /** Never throws. A failure is logged by its type only, since its message could quote the input. */
    void log(Exchange exchange) {
        String line;
        try {
            line = render(exchange);
        } catch (Exception | StackOverflowError failure) {
            line = "{\"ts\":\"" + Instant.now() + "\",\"error\":\"" + failure.getClass().getSimpleName() + "\"}";
        }
        sink.accept(line);
    }

    private String render(Exchange exchange) throws JsonProcessingException {
        ObjectNode requestHeaders = headers(exchange.request.headers);
        ObjectNode responseHeaders = headers(exchange.response.headers);
        String method = requestHeaders.path(":method").asText();
        String[] target = requestHeaders.path(":path").asText().split("\\?", 2);
        String status = responseHeaders.path(":status").asText();
        Optional<Match> match = spec.match(method, target[0]);

        ObjectNode line = json.createObjectNode();
        line.put("ts", Instant.now().toString());
        line.put("method", KNOWN_METHODS.contains(method) ? method : "OTHER");
        line.put("route", match.map(found -> found.operation().template()).orElse("unmatched"));
        match.ifPresent(found -> line.put("operation", found.operation().id()));
        if (status.matches("\\d{3}")) {
            line.put("status", Integer.parseInt(status));
        }
        line.put("durationMs", TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - exchange.startedAt));
        line.put("complete", exchange.request.ended && exchange.response.ended);

        ObjectNode request = line.putObject("request");
        ObjectNode response = line.putObject("response");
        if (match.isEmpty()) {
            request.put("bodyBytes", exchange.request.bodyBytes);
            response.put("bodyBytes", exchange.response.bodyBytes);
            return json.writeValueAsString(line);
        }

        Operation operation = match.get().operation();
        ObjectNode path = json.createObjectNode();
        match.get().pathValues().forEach((name, value) -> path.put(name, decode(value.replace("+", "%2B"))));
        set(request, "path", redactor.parameters(operation, "path", path));
        set(request, "query", redactor.parameters(operation, "query",
                pairs(target.length > 1 ? target[1] : "", "&", true)));
        set(request, "cookies", redactor.parameters(operation, "cookie",
                pairs(requestHeaders.path("cookie").asText(), ";", false)));
        set(request, "headers", redactor.parameters(operation, "header", regular(requestHeaders)));
        set(request, "body", body(exchange.request, requestHeaders,
                (type, body) -> redactor.requestBody(operation, type, body)));

        if (line.has("status")) {
            set(response, "headers", redactor.responseHeaders(operation, status, regular(responseHeaders)));
            set(response, "body", body(exchange.response, responseHeaders,
                    (type, body) -> redactor.responseBody(operation, status, type, body)));
        }

        String rendered = json.writeValueAsString(line);
        if (rendered.length() <= MAX_LINE) {
            return rendered;
        }
        line.set("request", omitted("line too long", exchange.request));
        line.set("response", omitted("line too long", exchange.response));
        return json.writeValueAsString(line);
    }

    private JsonNode body(Message message, ObjectNode headers,
                          BiFunction<String, JsonNode, JsonNode> redaction) {
        if (message.bodyBytes == 0) {
            return null;
        }
        if (message.tooLarge()) {
            return omitted("too large", message);
        }
        if (!message.ended) {
            return omitted("incomplete", message);
        }
        if (headers.has("content-encoding") && !headers.path("content-encoding").asText().equals("identity")) {
            return omitted("encoded", message);
        }
        String contentType = headers.path("content-type").asText();
        String type = contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
        try {
            if (type.endsWith("/json") || type.endsWith("+json")) {
                return redaction.apply(contentType, json.readTree(message.body.toByteArray()));
            }
            if (type.equals("application/x-www-form-urlencoded")) {
                return redaction.apply(contentType, pairs(message.body.toStringUtf8(), "&", true));
            }
        } catch (IOException malformed) {
            return omitted("malformed", message);
        }
        return omitted("unsupported type", message);
    }

    private ObjectNode omitted(String reason, Message message) {
        return json.createObjectNode().put("_omitted", reason).put("bytes", message.bodyBytes);
    }

    private ObjectNode headers(HeaderMap headers) {
        ObjectNode out = json.createObjectNode();
        for (HeaderValue header : headers.getHeadersList()) {
            String value = header.getRawValue().isEmpty() ? header.getValue() : header.getRawValue().toStringUtf8();
            add(out, header.getKey().toLowerCase(Locale.ROOT), value);
        }
        return out;
    }

    /** Without Envoy's pseudo headers, and without the cookies, which are handled one by one. */
    private static ObjectNode regular(ObjectNode headers) {
        ObjectNode out = headers.deepCopy();
        out.properties().stream().map(java.util.Map.Entry::getKey)
                .filter(name -> name.startsWith(":") || name.equals("cookie")).toList()
                .forEach(out::remove);
        return out;
    }

    private ObjectNode pairs(String text, String separator, boolean encoded) {
        ObjectNode out = json.createObjectNode();
        for (String pair : text.split(separator)) {
            if (!pair.isBlank()) {
                String[] parts = pair.split("=", 2);
                String value = parts.length > 1 ? parts[1] : "";
                add(out, encoded ? decode(parts[0]) : parts[0].trim(), encoded ? decode(value) : value.trim());
            }
        }
        return out;
    }

    /** A repeated name becomes a list, so no occurrence is lost. */
    private static void add(ObjectNode out, String name, String value) {
        JsonNode existing = out.get(name);
        if (existing == null) {
            out.put(name, value);
        } else if (existing instanceof ArrayNode list) {
            list.add(value);
        } else {
            out.putArray(name).add(existing).add(value);
        }
    }

    private static String decode(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException malformed) {
            return value;
        }
    }

    private static void set(ObjectNode target, String name, JsonNode value) {
        if (value != null) {
            target.set(name, value);
        }
    }
}
