package io.xdataclassification.policy;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.xdataclassification.policy.ApiSpec.Operation;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class RedactorTest {

    private static final String JSON = "application/json; charset=utf-8";

    private final ObjectMapper json = new ObjectMapper();
    private final ApiSpec customers = load("src/test/resources/customer-api.yaml");
    private final ApiSpec tricky = load("src/test/resources/tricky-api.yaml");

    @Test
    void classifiedIsMaskedSafeIsReadableAndTheRestIsHidden() throws Exception {
        assertThat(customer("""
                {"id":"c-42","email":"ada@example.com","password":"hunter2","fullName":"Ada",
                 "address":{"street":"Dam 1","city":"Amsterdam"},"new@field.com":"x"}""", "Customer.id", "Address.city"))
                .isEqualTo("""
                {"id":"c-42","email":"a***@example.com","fullName":"***",\
                "address":{"street":"***","city":"Amsterdam"},"_undeclared":1}""");
    }

    @Test
    void neitherTheSafeListNorPublicSensitivityOverridesAClassification() throws Exception {
        assertThat(customer("{\"displayName\":\"Ada Lovelace\"}", "Customer.displayName"))
                .isEqualTo("{\"displayName\":\"Ada ********\"}");
    }

    @Test
    void aSafeFieldOnlyExposesPlainValues() throws Exception {
        assertThat(customer("{\"id\":{\"ssn\":\"123\"}}", "Customer.id")).isEqualTo("{\"id\":{\"_undeclared\":1}}");
        assertThat(customer("{\"id\":\"" + "x".repeat(600) + "\"}", "Customer.id")).hasSizeLessThan(530);
    }

    @Test
    void anUnexpectedShapeIsStillMasked() throws Exception {
        assertThat(customer("{\"ssn\":{\"a\":\"123\"},\"email\":[\"ada@example.com\"],\"address\":\"Dam 1\"}"))
                .isEqualTo("{\"ssn\":\"***\",\"email\":[\"a***@example.com\"],\"address\":\"***\"}");
        assertThat(customer("[{\"id\":\"c-42\"}]")).isEqualTo("[{\"_undeclared\":1}]");
        assertThat(customer("\"text\"")).isEqualTo("\"***\"");
    }

    @Test
    void theStrictestOfSeveralSchemasWins() throws Exception {
        assertThat(dog("{\"name\":\"Rex\",\"chip\":\"12345678\",\"owner\":\"987\",\"either\":\"12345678\"}",
                "Animal.name", "Animal.chip"))
                .isEqualTo("{\"name\":\"Rex\",\"chip\":\"****5678\",\"owner\":\"***\"}");
    }

    @Test
    void aClassifiedObjectCollapsesAndAnInvalidAnnotationMasksFully() throws Exception {
        assertThat(dog("{\"vet\":{\"name\":\"Dr. Who\"},\"broken\":\"12345678\"}", "getThing.response.broken"))
                .isEqualTo("{\"vet\":\"***\",\"broken\":\"***\"}");
        assertThat(tricky.problems()).singleElement().asString().contains("broken");
    }

    @Test
    void followsRecursiveSchemasAndStopsAtTheDepthLimit() throws Exception {
        assertThat(dog("{\"parent\":{\"parent\":{\"chip\":\"12345678\"}}}"))
                .isEqualTo("{\"parent\":{\"parent\":{\"chip\":\"****5678\"}}}");
        String deep = "{\"parent\":".repeat(100) + "{\"name\":\"Rex\"}" + "}".repeat(100);
        assertThat(dog(deep, "Animal.name")).doesNotContain("Rex");
    }

    @Test
    void longListsAreCutOff() throws Exception {
        String tags = "\"x\"" + ",\"x\"".repeat(149);
        assertThat(dog("{\"tags\":[" + tags + "]}")).contains("… 50 more");
    }

    @Test
    void parametersFollowTheSameRules() {
        Operation find = customers.match("GET", "/customers").orElseThrow().operation();
        Redactor redactor = redactor(customers, "query:limit", "header:Authorization", "header:user-agent");
        ObjectNode query = json.createObjectNode().put("email", "ada@example.com").put("limit", "5").put("q", "ada");
        assertThat(redactor.parameters(find, "query", query).toString())
                .matches("\\{\"email\":\"tok_\\w{16}\",\"limit\":\"5\",\"_undeclared\":1}");

        ObjectNode headers = json.createObjectNode().put("authorization", "Bearer x").put("user-agent", "curl");
        assertThat(redactor.parameters(find, "header", headers))
                .hasToString("{\"user-agent\":\"curl\",\"_undeclared\":1}");
    }

    @Test
    void classificationIsFoundThroughAParameterReferenceAndAResponseHeader() {
        Operation get = tricky.match("GET", "/v1/things/123").orElseThrow().operation();
        Redactor redactor = redactor(tricky, "path:id", "header:x-owner");
        assertThat(redactor.parameters(get, "path", json.createObjectNode().put("id", "123")))
                .hasToString("{\"id\":\"***\"}");
        assertThat(redactor.responseHeaders(get, "200", json.createObjectNode().put("x-owner", "Ada")))
                .hasToString("{\"x-owner\":\"***\"}");
    }

    @Test
    void matchesTheMostConcreteOperationUnderTheServerPath() {
        assertThat(tricky.match("GET", "/v1/things/me").orElseThrow().operation().id()).isEqualTo("getMe");
        assertThat(tricky.match("GET", "/v1/things/7").orElseThrow().pathValues()).containsEntry("id", "7");
        assertThat(tricky.match("GET", "/things/7")).isEmpty();
        assertThat(tricky.match("DELETE", "/v1/things/7")).isEmpty();
    }

    @Test
    void serverUrlsMayContainVariables(@TempDir Path dir) throws Exception {
        String document = Files.readString(Path.of("src/test/resources/tricky-api.yaml"));
        for (String url : List.of("https://{region}.example.com/v1", "{baseUrl}/v1", "/v1", "https://a.com/{version}")) {
            Path file = Files.writeString(dir.resolve("api.yaml"),
                    document.replace("https://example.com/v1/", "'" + url + "'"));
            assertThat(ApiSpec.load(file).match("GET", "/v1/things/7")).as(url).isPresent();
        }
    }

    private String customer(String body, String... safe) throws Exception {
        Operation create = customers.match("POST", "/customers").orElseThrow().operation();
        return redactor(customers, safe).requestBody(create, JSON, json.readTree(body)).toString();
    }

    private String dog(String body, String... safe) throws Exception {
        Operation get = tricky.match("GET", "/v1/things/7").orElseThrow().operation();
        JsonNode redacted = redactor(tricky, safe).responseBody(get, "200", JSON, json.readTree(body));
        return redacted.toString();
    }

    private static Redactor redactor(ApiSpec spec, String... safe) {
        return new Redactor(spec, new Masker("secret".getBytes()), List.of(safe));
    }

    private static ApiSpec load(String file) {
        try {
            return ApiSpec.load(Path.of(file));
        } catch (java.io.IOException failure) {
            throw new java.io.UncheckedIOException(failure);
        }
    }
}
