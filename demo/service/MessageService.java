import com.sun.net.httpserver.HttpServer;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.util.UUID;
import java.util.concurrent.Executors;

/**
 * POST /v1/messages accepts a message and returns its new id. It knows nothing about logging or
 * classification. It listens on loopback only, so the sidecar is the only way in.
 */
class MessageService {

    public static void main(String[] args) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 8080), 0);
        server.setExecutor(Executors.newCachedThreadPool());
        server.createContext("/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            boolean found = exchange.getRequestURI().getPath().equals("/v1/messages");
            boolean create = found && exchange.getRequestMethod().equals("POST");
            byte[] body = (create ? "{\"id\":\"" + UUID.randomUUID() + "\"}" : "{}").getBytes();
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(create ? 201 : found ? 405 : 404, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
    }
}
