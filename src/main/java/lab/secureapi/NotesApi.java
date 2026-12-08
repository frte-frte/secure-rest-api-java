package lab.secureapi;

import com.fasterxml.jackson.databind.JsonNode;
import com.nimbusds.jose.JOSEException;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.sql.SQLException;
import java.time.Duration;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

final class NotesApi implements AutoCloseable {
    private static final String BEARER = "Bearer";
    private static final System.Logger LOGGER = System.getLogger(NotesApi.class.getName());
    private final NotesStore store;
    private final Tokens tokens;
    private final String dummyHash;
    private final LoginLimit loginLimit = new LoginLimit();
    private final HttpServer server;
    private final ExecutorService workers;

    NotesApi(NotesStore store, Tokens tokens, int port) throws IOException {
        this.store = store;
        this.tokens = tokens;
        dummyHash = Passwords.hash(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", port), 32);
        workers = Executors.newFixedThreadPool(4);
        server.setExecutor(workers);
        server.createContext("/auth/login", exchange -> route(exchange, this::login));
        server.createContext("/api/data", exchange -> route(exchange, request -> requireJwt(request, this::data)));
        server.createContext("/", exchange -> {
            try (exchange) {
                HttpJson.error(exchange, 404, "Route not found.");
            }
        });
    }

    void start() {
        server.start();
    }

    int port() {
        return server.getAddress().getPort();
    }

    @Override
    public void close() {
        server.stop(0);
        workers.shutdownNow();
    }

    private void route(HttpExchange exchange, Route handler) throws IOException {
        try (exchange) {
            try {
                if (!exchange.getHttpContext().getPath().equals(exchange.getRequestURI().getRawPath())) {
                    HttpJson.error(exchange, 404, "Route not found.");
                    return;
                }
                handler.handle(exchange);
            } catch (HttpJson.ClientError error) {
                HttpJson.error(exchange, error.status(), error.getMessage());
            } catch (SQLException | JOSEException error) {
                LOGGER.log(System.Logger.Level.ERROR, "Request could not be completed.", error);
                HttpJson.error(exchange, 500, "Unexpected server error.");
            }
        }
    }

    private void login(HttpExchange exchange) throws IOException, SQLException, JOSEException, HttpJson.ClientError {
        if (!"POST".equals(exchange.getRequestMethod())) {
            methodNotAllowed(exchange, "POST");
            return;
        }
        if (!loginLimit.allow(exchange.getRemoteAddress().getAddress())) {
            exchange.getResponseHeaders().set("Retry-After", "60");
            HttpJson.error(exchange, 429, "Too many login requests.");
            return;
        }

        JsonNode input = HttpJson.requestObject(exchange, "username", "password");
        String username = input.get("username").textValue();
        if (!Passwords.validUsername(username)) {
            throw new HttpJson.ClientError(400, "Invalid username or password format.");
        }
        char[] password = input.get("password").textValue().toCharArray();
        byte[] encodedPassword;
        try {
            encodedPassword = Passwords.encode(password);
        } catch (IllegalArgumentException invalid) {
            throw new HttpJson.ClientError(400, "Invalid username or password format.");
        } finally {
            Arrays.fill(password, '\0');
        }

        try {
            NotesStore.User user = store.findUser(username);
            String hash = user == null ? dummyHash : user.passwordHash();
            if (!Passwords.matches(encodedPassword, hash) || user == null) {
                unauthorized(exchange, "Invalid credentials.");
                return;
            }
            HttpJson.send(exchange, 200, Map.of(
                "access_token", tokens.issue(user.id()), "token_type", BEARER,
                "expires_in", Tokens.LIFETIME.toSeconds()));
        } finally {
            Arrays.fill(encodedPassword, (byte) 0);
        }
    }

    private void requireJwt(HttpExchange exchange, ProtectedRoute handler)
        throws IOException, SQLException, HttpJson.ClientError {
        List<String> headers = exchange.getRequestHeaders().get("Authorization");
        if (headers == null || headers.size() != 1) {
            unauthorized(exchange, "A bearer token is required.");
            return;
        }
        String[] parts = headers.get(0).strip().split(" +", 3);
        if (parts.length != 2 || !HttpJson.matchesAsciiToken(parts[0], "bearer")) {
            unauthorized(exchange, "A bearer token is required.");
            return;
        }
        OptionalLong id = tokens.subject(parts[1]);
        if (id.isEmpty() || !store.userExists(id.getAsLong())) {
            unauthorized(exchange, "Invalid or expired token.");
            return;
        }
        handler.handle(exchange, id.getAsLong());
    }

    private void data(HttpExchange exchange, long ownerId) throws IOException, SQLException, HttpJson.ClientError {
        switch (exchange.getRequestMethod()) {
            case "GET" -> {
                var notes = store.notesFor(ownerId).stream().map(NotesApi::noteResponse).toList();
                HttpJson.send(exchange, 200, Map.of("items", notes));
            }
            case "POST" -> {
                JsonNode input = HttpJson.requestObject(exchange, "title", "body");
                String title = input.get("title").textValue();
                String body = input.get("body").textValue();
                if (title.isBlank() || !validText(title, 120) || !validText(body, 2000)) {
                    throw new HttpJson.ClientError(400, "Provide a nonblank title (1 to 120 characters) and body (1 to 2000 characters).");
                }
                HttpJson.send(exchange, 201, noteResponse(store.addNote(ownerId, title, body)));
            }
            default -> methodNotAllowed(exchange, "GET, POST");
        }
    }

    private static boolean validText(String value, int maxLength) {
        return !value.isEmpty() && value.codePointCount(0, value.length()) <= maxLength
            && value.indexOf('\0') < 0 && StandardCharsets.UTF_8.newEncoder().canEncode(value);
    }

    private static Map<String, Object> noteResponse(NotesStore.Note note) {
        return Map.of("id", note.id(), "title", escapeHtml(note.title()), "body", escapeHtml(note.body()));
    }

    private static String escapeHtml(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static void unauthorized(HttpExchange exchange, String error) throws IOException {
        exchange.getResponseHeaders().set("WWW-Authenticate", BEARER + " realm=\"secure-api\"");
        HttpJson.error(exchange, 401, error);
    }

    private static void methodNotAllowed(HttpExchange exchange, String allowed) throws IOException {
        exchange.getResponseHeaders().set("Allow", allowed);
        HttpJson.error(exchange, 405, "Method not allowed.");
    }

    @FunctionalInterface
    private interface Route {
        void handle(HttpExchange exchange) throws IOException, SQLException, JOSEException, HttpJson.ClientError;
    }

    @FunctionalInterface
    private interface ProtectedRoute {
        void handle(HttpExchange exchange, long ownerId) throws IOException, SQLException, HttpJson.ClientError;
    }

    private static final class LoginLimit {
        private static final long WINDOW = Duration.ofMinutes(1).toNanos();
        private final Map<InetAddress, Integer> attempts = new HashMap<>();
        private long windowStart = System.nanoTime();

        synchronized boolean allow(InetAddress address) {
            long now = System.nanoTime();
            if (now - windowStart >= WINDOW) {
                attempts.clear();
                windowStart = now;
            }
            int count = attempts.getOrDefault(address, 0);
            if (count >= 10) {
                return false;
            }
            attempts.put(address, count + 1);
            return true;
        }
    }
}
