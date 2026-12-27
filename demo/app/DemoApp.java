import com.sun.net.httpserver.HttpServer;

import java.net.InetSocketAddress;
import java.util.concurrent.Executors;

/** Stands in for the application behind Envoy: echoes a posted customer, and serves a fixed one. */
class DemoApp {

    private static final String ADA = """
            {"id":"c-42","email":"ada@example.com","cardNumber":"4111111111111234","ssn":"123-45-6789",\
            "password":"hunter2","fullName":"Ada Lovelace","address":{"street":"Hollandstraat 1","city":"Amsterdam"}}""";

    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(8080), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", exchange -> {
            boolean post = exchange.getRequestMethod().equals("POST");
            byte[] posted = exchange.getRequestBody().readAllBytes();
            boolean list = exchange.getRequestURI().getPath().equals("/customers");
            byte[] body = post ? posted : (list ? "[" + ADA + "]" : ADA).getBytes();
            String type = exchange.getRequestHeaders().getFirst("Content-Type");
            exchange.getResponseHeaders().set("Content-Type", post && type != null ? type : "application/json");
            exchange.sendResponseHeaders(post ? 201 : 200, body.length == 0 ? -1 : body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }
}
