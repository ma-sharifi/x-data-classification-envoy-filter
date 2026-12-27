package io.xdataclassification.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;

import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.Comparator;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** An OpenAPI 3 document (YAML or JSON): finds the operation for a call and the schemas for its parts. */
public final class ApiSpec {

    private static final Set<String> METHODS =
            Set.of("get", "put", "post", "delete", "options", "head", "patch", "trace");
    private static final Pattern TEMPLATE_PARAMETER = Pattern.compile("\\{([^}]+)}");

    /**
     * One schema that describes a value.
     *
     * @param location name used by the safe list, such as {@code Customer} or {@code Customer.address}
     */
    record Definition(String location, JsonNode schema) {
    }

    /** One method on one path template. */
    public record Operation(String id, String method, String template, List<String> pathParameters,
                            Pattern pattern, JsonNode pathItem, JsonNode node) {
    }

    /** An operation together with the raw values its path template captured. */
    public record Match(Operation operation, Map<String, String> pathValues) {
    }

    private final JsonNode root;
    private final List<String> problems = new ArrayList<>();
    private final Map<JsonNode, Masking> maskings = new IdentityHashMap<>();
    private final List<Operation> operations = new ArrayList<>();
    private final List<Pattern> basePaths = new ArrayList<>();

    private ApiSpec(JsonNode root) {
        this.root = root;
        index(root, "#");
        root.path("servers").forEach(server -> basePaths.add(basePath(server.path("url").asText())));
        root.path("paths").fields().forEachRemaining(path -> addOperations(path.getKey(), deref(path.getValue())));
        // The most concrete template wins, so /customers/me is tried before /customers/{id}.
        operations.sort(Comparator.comparingInt((Operation operation) -> operation.pathParameters().size()));
    }

    public static ApiSpec load(Path file) throws IOException {
        JsonNode root = new YAMLMapper().readTree(file.toFile());
        if (!root.path("openapi").asText().startsWith("3.")) {
            throw new IllegalArgumentException(file + " is not an OpenAPI 3 document");
        }
        return new ApiSpec(root);
    }

    /** Invalid annotations. The fields they sit on are fully masked. */
    public List<String> problems() {
        return List.copyOf(problems);
    }

    /** @param rawPath the request path, without the query string and still percent-encoded */
    public Optional<Match> match(String method, String rawPath) {
        for (Pattern basePath : basePaths.isEmpty() ? List.of(basePath("")) : basePaths) {
            Matcher base = basePath.matcher(rawPath);
            if (!base.lookingAt()) {
                continue;
            }
            String path = rawPath.substring(base.end());
            for (Operation operation : operations) {
                if (!operation.method().equalsIgnoreCase(method)) {
                    continue;
                }
                Matcher matcher = operation.pattern().matcher(path);
                if (matcher.matches()) {
                    Map<String, String> values = new LinkedHashMap<>();
                    for (int i = 0; i < operation.pathParameters().size(); i++) {
                        values.put(operation.pathParameters().get(i), matcher.group(i + 1));
                    }
                    return Optional.of(new Match(operation, values));
                }
            }
        }
        return Optional.empty();
    }

    Masking maskingOf(Collection<Definition> definitions) {
        return Masking.strictest(definitions.stream()
                .map(definition -> maskings.get(definition.schema()))
                .filter(masking -> masking != null)
                .toList());
    }

    /** @param in {@code path}, {@code query}, {@code header} or {@code cookie}; empty when undeclared */
    List<Definition> parameter(Operation operation, String in, String name) {
        for (JsonNode owner : List.of(operation.node(), operation.pathItem())) {
            for (JsonNode candidate : owner.path("parameters")) {
                JsonNode parameter = deref(candidate);
                String declared = parameter.path("name").asText();
                boolean sameName = in.equals("header") ? declared.equalsIgnoreCase(name) : declared.equals(name);
                if (sameName && parameter.path("in").asText().equals(in)) {
                    return parameterDefinitions(in + ":" + name, parameter);
                }
            }
        }
        return List.of();
    }

    List<Definition> responseHeader(Operation operation, String status, String name) {
        var headers = response(operation, status).path("headers").fields();
        while (headers.hasNext()) {
            var header = headers.next();
            if (header.getKey().equalsIgnoreCase(name)) {
                return parameterDefinitions("header:" + name, deref(header.getValue()));
            }
        }
        return List.of();
    }

    List<Definition> requestBody(Operation operation, String mediaType) {
        return body(deref(operation.node().path("requestBody")), mediaType, operation.id() + ".request");
    }

    List<Definition> responseBody(Operation operation, String status, String mediaType) {
        return body(response(operation, status), mediaType, operation.id() + ".response");
    }

    /** Empty when no schema declares the property. */
    List<Definition> property(Collection<Definition> owners, String name) {
        List<Definition> declared = new ArrayList<>();
        for (Definition owner : owners) {
            JsonNode schema = owner.schema().path("properties").get(name);
            if (schema != null) {
                declared.add(new Definition(owner.location() + "." + name, schema));
            }
        }
        return declared;
    }

    List<Definition> items(Collection<Definition> arrays) {
        List<Definition> items = new ArrayList<>();
        for (Definition array : arrays) {
            if (array.schema().has("items")) {
                items.add(new Definition(array.location(), array.schema().get("items")));
            }
            array.schema().path("prefixItems")
                    .forEach(item -> items.add(new Definition(array.location(), item)));
        }
        return expand(items);
    }

    /** Adds everything the definitions refer to or are composed of. */
    List<Definition> expand(Collection<Definition> definitions) {
        List<Definition> result = new ArrayList<>();
        Set<JsonNode> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        definitions.forEach(definition -> expand(definition, result, seen));
        return result;
    }

    private void expand(Definition definition, List<Definition> result, Set<JsonNode> seen) {
        JsonNode schema = definition.schema();
        if (!seen.add(schema)) {
            return;
        }
        result.add(definition);
        if (schema.path("$ref").isTextual()) {
            String ref = schema.get("$ref").asText();
            String location = ref.startsWith("#/components/schemas/")
                    ? ref.substring(ref.lastIndexOf('/') + 1) : definition.location();
            expand(new Definition(location, resolve(ref)), result, seen);
        }
        for (String keyword : List.of("allOf", "anyOf", "oneOf")) {
            schema.path(keyword).forEach(part ->
                    expand(new Definition(definition.location(), part), result, seen));
        }
        for (String keyword : List.of("then", "else")) {
            if (schema.has(keyword)) {
                expand(new Definition(definition.location(), schema.get(keyword)), result, seen);
            }
        }
    }

    /** A list-valued parameter arrives as one string, so a classification on its items covers all of it. */
    private List<Definition> parameterDefinitions(String location, JsonNode parameter) {
        List<Definition> own = expand(List.of(
                new Definition(location, parameter), new Definition(location, parameter.path("schema"))));
        List<Definition> all = new ArrayList<>(own);
        all.addAll(items(own));
        return all;
    }

    private JsonNode response(Operation operation, String status) {
        JsonNode responses = operation.node().path("responses");
        for (String key : List.of(status, status.charAt(0) + "XX", "default")) {
            if (responses.has(key)) {
                return deref(responses.get(key));
            }
        }
        return responses.path(status);
    }

    private List<Definition> body(JsonNode owner, String mediaType, String location) {
        JsonNode content = owner.path("content");
        String range = mediaType.substring(0, mediaType.indexOf('/') + 1) + "*";
        for (String wanted : List.of(mediaType, range, "*/*")) {
            var entries = content.fields();
            while (entries.hasNext()) {
                var entry = entries.next();
                if (baseType(entry.getKey()).equals(wanted)) {
                    return expand(List.of(new Definition(location, entry.getValue().path("schema"))));
                }
            }
        }
        return List.of();
    }

    /** The media type without its parameters, in lower case. */
    static String baseType(String contentType) {
        return contentType.split(";", 2)[0].trim().toLowerCase(Locale.ROOT);
    }

    /** Parses every annotation once and rejects references that cannot be followed. */
    private void index(JsonNode node, String where) {
        if (node.path("$ref").isTextual()) {
            resolve(node.get("$ref").asText());
        }
        if (node.has(Masking.EXTENSION)) {
            try {
                maskings.put(node, Masking.parse(node.get(Masking.EXTENSION)));
            } catch (IllegalArgumentException invalid) {
                problems.add(where + ": " + invalid.getMessage());
                maskings.put(node, Masking.FULL);
            }
        }
        if (node.isObject()) {
            node.fields().forEachRemaining(field -> index(field.getValue(), where + "/" + field.getKey()));
        } else {
            for (int i = 0; i < node.size(); i++) {
                index(node.get(i), where + "/" + i);
            }
        }
    }

    private JsonNode deref(JsonNode node) {
        JsonNode current = node;
        for (int hops = 0; current.path("$ref").isTextual() && hops < 10; hops++) {
            current = resolve(current.get("$ref").asText());
        }
        return current;
    }

    private JsonNode resolve(String ref) {
        if (!ref.startsWith("#/")) {
            throw new IllegalArgumentException("Unsupported $ref " + ref + ": bundle the document into one file");
        }
        JsonNode target = root.at(URLDecoder.decode(ref.substring(1).replace("+", "%2B"), StandardCharsets.UTF_8));
        if (target.isMissingNode()) {
            throw new IllegalArgumentException("$ref " + ref + " points at nothing");
        }
        return target;
    }

    private void addOperations(String template, JsonNode pathItem) {
        List<String> names = new ArrayList<>();
        Pattern pattern = templatePattern(template, names);

        pathItem.fields().forEachRemaining(entry -> {
            if (METHODS.contains(entry.getKey())) {
                String method = entry.getKey().toUpperCase(Locale.ROOT);
                String id = entry.getValue().path("operationId").asText(method + " " + template);
                operations.add(new Operation(id, method, template, names, pattern, pathItem, entry.getValue()));
            }
        });
    }

    /** Each {parameter} matches one path segment; its name is added to {@code names}. */
    private static Pattern templatePattern(String template, List<String> names) {
        StringBuilder regex = new StringBuilder();
        Matcher matcher = TEMPLATE_PARAMETER.matcher(template);
        int end = 0;
        while (matcher.find()) {
            regex.append(Pattern.quote(template.substring(end, matcher.start()))).append("([^/]+)");
            names.add(matcher.group(1));
            end = matcher.end();
        }
        return Pattern.compile(regex.append(Pattern.quote(template.substring(end))).toString());
    }

    /** The path of a server URL. The URL may contain {variables}, so it is not always a valid URI. */
    private static Pattern basePath(String serverUrl) {
        String path = serverUrl.replaceFirst("^(?:[^/]*//)?[^/]*", "").replaceFirst("/+$", "");
        return templatePattern(path, new ArrayList<>());
    }
}
