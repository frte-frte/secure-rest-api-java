package lab.secureapi;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.sun.net.httpserver.HttpExchange;
import java.io.IOException;
import java.util.Map;

final class HttpJson {
    private static final int MAX_REQUEST_BYTES = 16 * 1024;
    private static final JsonMapper JSON = JsonMapper.builder()
        .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
        .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
        .build();

    private HttpJson() {}

    static JsonNode requestObject(HttpExchange exchange, String firstField, String secondField)
        throws IOException, ClientError {
        String header = exchange.getRequestHeaders().getFirst("Content-Type");
        if (header == null || !matchesAsciiToken(header.split(";", 2)[0].strip(), "application/json")) {
            throw new ClientError(415, "Content-Type must be application/json.");
        }
        byte[] body = exchange.getRequestBody().readNBytes(MAX_REQUEST_BYTES + 1);
        if (body.length > MAX_REQUEST_BYTES) {
            throw new ClientError(413, "JSON body exceeds 16 KiB.");
        }
        try {
            JsonNode fields = JSON.readTree(body);
            if (fields == null || !fields.isObject() || fields.size() != 2
                || !fields.path(firstField).isTextual() || !fields.path(secondField).isTextual()) {
                throw new ClientError(400, "Provide JSON string fields " + firstField + " and " + secondField + ".");
            }
            return fields;
        } catch (JsonProcessingException malformed) {
            throw new ClientError(400, "Invalid JSON.");
        }
    }

    static void send(HttpExchange exchange, int status, Object body) throws IOException {
        byte[] bytes = JSON.writeValueAsBytes(body);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
        exchange.getResponseHeaders().set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
        if ("HEAD".equals(exchange.getRequestMethod())) {
            exchange.sendResponseHeaders(status, -1);
        } else {
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
        }
    }

    static void error(HttpExchange exchange, int status, String message) throws IOException {
        send(exchange, status, Map.of("error", message));
    }

    static boolean matchesAsciiToken(String actual, String expectedLowercase) {
        if (actual.length() != expectedLowercase.length()) {
            return false;
        }
        for (int i = 0; i < actual.length(); i++) {
            char character = actual.charAt(i);
            if (character >= 'A' && character <= 'Z') {
                character += 'a' - 'A';
            }
            if (character != expectedLowercase.charAt(i)) {
                return false;
            }
        }
        return true;
    }

    static final class ClientError extends Exception {
        private static final long serialVersionUID = 1L;
        private final int status;

        ClientError(int status, String message) {
            super(message);
            this.status = status;
        }

        int status() {
            return status;
        }
    }
}
