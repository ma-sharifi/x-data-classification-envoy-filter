package io.xdataclassification.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import io.xdataclassification.policy.ApiSpec.Definition;
import io.xdataclassification.policy.ApiSpec.Operation;

import java.util.Collection;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * Applies the classifications to the parts of a call. In this order:
 * <ol>
 *   <li>a classified value gets its declared masking, whatever its sensitivity;</li>
 *   <li>a value on the safe list is written as it is;</li>
 *   <li>any other declared value is fully masked;</li>
 *   <li>an undeclared value is only counted, because even its name comes from the caller.</li>
 * </ol>
 *
 * <p>Methods return {@code null} when there is nothing to log.
 */
public final class Redactor {

    static final String UNDECLARED = "_undeclared";

    private static final int MAX_DEPTH = 32;
    private static final int MAX_ITEMS = 100;
    private static final int MAX_TEXT = 512;
    /** Credentials by definition; the safe list cannot expose them. */
    private static final Set<String> NEVER_SAFE = Set.of("header:authorization", "header:proxy-authorization",
            "header:cookie", "header:set-cookie");

    private final ApiSpec spec;
    private final Masker masker;
    private final Set<String> safe;

    public Redactor(ApiSpec spec, Masker masker, Collection<String> safeList) {
        this.spec = spec;
        this.masker = masker;
        this.safe = safeList.stream()
                .map(entry -> entry.startsWith("header:") ? entry.toLowerCase(java.util.Locale.ROOT) : entry)
                .filter(entry -> !NEVER_SAFE.contains(entry))
                .collect(Collectors.toUnmodifiableSet());
    }

    public JsonNode requestBody(Operation operation, String contentType, JsonNode body) {
        return redact(spec.requestBody(operation, ApiSpec.baseType(contentType)),
                Set.of(operation.id() + ".request"), body, 0);
    }

    public JsonNode responseBody(Operation operation, String status, String contentType, JsonNode body) {
        return redact(spec.responseBody(operation, status, ApiSpec.baseType(contentType)),
                Set.of(operation.id() + ".response"), body, 0);
    }

    /** @param in {@code path}, {@code query}, {@code header} or {@code cookie} */
    public ObjectNode parameters(Operation operation, String in, ObjectNode values) {
        return named(in, values, name -> spec.parameter(operation, in, name));
    }

    public ObjectNode responseHeaders(Operation operation, String status, ObjectNode values) {
        return named("header", values, name -> spec.responseHeader(operation, status, name));
    }

    private ObjectNode named(String in, ObjectNode values,
                             java.util.function.Function<String, List<Definition>> lookup) {
        ObjectNode out = JsonNodeFactory.instance.objectNode();
        int undeclared = 0;
        for (var field : values.properties()) {
            String location = in + ":" + field.getKey();
            List<Definition> definitions = lookup.apply(field.getKey());
            if (definitions.isEmpty() && !safe.contains(location)) {
                undeclared++;
                continue;
            }
            JsonNode redacted = redact(definitions, Set.of(location), field.getValue(), 0);
            if (redacted != null) {
                out.set(field.getKey(), redacted);
            }
        }
        if (undeclared > 0) {
            out.put(UNDECLARED, undeclared);
        }
        return out.isEmpty() ? null : out;
    }

    /**
     * @param definitions every schema that describes the value, already expanded
     * @param locations   the names under which the safe list may allow the value; all of them must be listed
     */
    private JsonNode redact(List<Definition> definitions, Set<String> locations, JsonNode value, int depth) {
        Masking masking = spec.maskingOf(definitions);
        if (masking != null) {
            return mask(value, masking, depth);
        }
        if (depth > MAX_DEPTH) {
            return TextNode.valueOf(Masker.MASK);
        }
        if (value.isObject()) {
            return redactObject(definitions, value, depth);
        }
        if (value.isArray()) {
            List<Definition> items = spec.items(definitions);
            return eachItem(value, item -> redact(items, locations, item, depth + 1));
        }
        if (value.isNull()) {
            return value;
        }
        if (!safe.containsAll(locations)) {
            return TextNode.valueOf(Masker.MASK);
        }
        String text = value.asText();
        return text.length() <= MAX_TEXT ? value : TextNode.valueOf(text.substring(0, MAX_TEXT) + "…");
    }

    private ObjectNode redactObject(List<Definition> definitions, JsonNode value, int depth) {
        ObjectNode out = JsonNodeFactory.instance.objectNode();
        int undeclared = 0;
        for (var field : value.properties()) {
            List<Definition> declared = spec.property(definitions, field.getKey());
            if (declared.isEmpty()) {
                undeclared++;
                continue;
            }
            Set<String> locations = declared.stream().map(Definition::location).collect(Collectors.toSet());
            JsonNode redacted = redact(spec.expand(declared), locations, field.getValue(), depth + 1);
            if (redacted != null) {
                out.set(field.getKey(), redacted);
            }
        }
        if (undeclared > 0) {
            out.put(UNDECLARED, undeclared);
        }
        return out;
    }

    /** A classified list is masked item by item; a classified object collapses into one full mask. */
    private JsonNode mask(JsonNode value, Masking masking, int depth) {
        if (masking.strategy() == Masking.Strategy.REMOVE) {
            return null;
        }
        if (value.isArray() && depth <= MAX_DEPTH) {
            return eachItem(value, item -> mask(item, masking, depth + 1));
        }
        if (value.isNull()) {
            return value;
        }
        return TextNode.valueOf(value.isValueNode()
                ? masker.mask(value.asText(), masking) : masker.mask("", Masking.FULL));
    }

    private static ArrayNode eachItem(JsonNode array, java.util.function.UnaryOperator<JsonNode> redaction) {
        ArrayNode out = JsonNodeFactory.instance.arrayNode();
        for (int i = 0; i < Math.min(array.size(), MAX_ITEMS); i++) {
            JsonNode redacted = redaction.apply(array.get(i));
            if (redacted != null) {
                out.add(redacted);
            }
        }
        if (array.size() > MAX_ITEMS) {
            out.add("… " + (array.size() - MAX_ITEMS) + " more");
        }
        return out;
    }
}
