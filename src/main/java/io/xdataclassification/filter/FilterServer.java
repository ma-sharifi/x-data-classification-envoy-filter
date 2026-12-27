package io.xdataclassification.filter;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.dataformat.yaml.YAMLMapper;
import io.grpc.Server;
import io.grpc.netty.shaded.io.grpc.netty.NettyServerBuilder;
import io.xdataclassification.policy.ApiSpec;
import io.xdataclassification.policy.Masker;
import io.xdataclassification.policy.Redactor;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.util.List;

/** Usage: {@code java -jar filter.jar config.yaml}. Exchanges go to stdout, everything else to stderr. */
public final class FilterServer {

    /**
     * @param host    address to listen on; loopback when the filter is a sidecar of Envoy
     * @param openapi path of the OpenAPI document, relative to the config file
     * @param safe    values that may be logged as they are
     */
    record Config(@JsonProperty(required = true) String host,
                  @JsonProperty(required = true) int port,
                  @JsonProperty(required = true) String openapi,
                  @JsonProperty(required = true) List<String> safe) {
    }

    private FilterServer() {
    }

    public static void main(String[] args) throws Exception {
        Path file = Path.of(args[0]).toAbsolutePath();
        Config config = new YAMLMapper().readValue(file.toFile(), Config.class);
        ApiSpec spec = ApiSpec.load(file.resolveSibling(config.openapi()));
        spec.problems().forEach(problem -> System.err.println("Invalid annotation, fully masked: " + problem));

        Redactor redactor = new Redactor(spec, new Masker(tokenSecret()), config.safe());
        ExchangeLogger logger = new ExchangeLogger(spec, redactor, FilterServer::print);
        Server server = NettyServerBuilder.forAddress(new InetSocketAddress(config.host(), config.port()))
                .addService(new ExtProcService(logger))
                .build()
                .start();
        Runtime.getRuntime().addShutdownHook(new Thread(server::shutdown));
        System.err.println("Listening on " + server.getPort());
        server.awaitTermination();
    }

    /**
     * A filter that cannot write its log is as good as down, so it stops. Envoy then counts every call it
     * lets through, which raises the alert.
     */
    private static void print(String line) {
        System.out.println(line);
        if (System.out.checkError()) {
            System.err.println("Cannot write the log, stopping");
            Runtime.getRuntime().halt(1);
        }
    }

    private static byte[] tokenSecret() {
        String secret = System.getenv("TOKEN_SECRET");
        if (secret != null && !secret.isBlank()) {
            return secret.getBytes(StandardCharsets.UTF_8);
        }
        System.err.println("TOKEN_SECRET is not set: tokens will change on every restart");
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        return random;
    }
}
