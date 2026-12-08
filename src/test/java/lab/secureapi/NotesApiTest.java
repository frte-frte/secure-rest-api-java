package lab.secureapi;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.json.JsonMapper;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class NotesApiTest {
    @TempDir
    static Path directory;
    private static final JsonMapper JSON = JsonMapper.builder().build();
    private static final HttpClient CLIENT = HttpClient.newHttpClient();
    private static final String PASSWORD = UUID.randomUUID().toString();
    private static String key;
    private static NotesApi api;
    private static NotesStore store;

    @BeforeAll
    static void start() throws Exception {
        byte[] secret = new byte[32];
        new SecureRandom().nextBytes(secret);
        key = HexFormat.of().formatHex(secret);
        store = new NotesStore(directory.resolve("test-notes"));
        for (String username : new String[]{"alice", "bob"}) {
            store.createUser(username, Passwords.hash(PASSWORD.getBytes(StandardCharsets.UTF_8)));
        }
        api = new NotesApi(store, new Tokens(key, Clock.systemUTC()), 0);
        api.start();
    }

    @AfterAll
    static void stop() {
        if (api != null) {
            api.close();
        }
    }

    @Test
    void loginIssuesShortLivedTokenAndPasswordsUseIndividualSalts() throws Exception {
        String alice = store.findUser("alice").passwordHash();
        String bob = store.findUser("bob").passwordHash();
        assertTrue(alice.startsWith("$2a$12$"));
        assertFalse(alice.contains(PASSWORD));
        assertNotEquals(alice, bob);
        var response = login(api, "alice", PASSWORD);
        assertEquals(200, response.statusCode());
        assertEquals("no-store", response.headers().firstValue("cache-control").orElseThrow());
        assertEquals(900, json(response).get("expires_in").asInt());
        assertEquals("Bearer", json(response).get("token_type").asText());
    }

    @Test
    void loginErrorsDoNotRevealAccountExistence() throws Exception {
        var wrong = login(api, "alice", UUID.randomUUID().toString());
        var missing = login(api, "missing", PASSWORD);
        assertEquals(401, wrong.statusCode());
        assertEquals(401, missing.statusCode());
        assertEquals(json(wrong), json(missing));
    }

    @Test
    void protectedMethodsRejectRequestsWithoutToken() throws Exception {
        for (String method : new String[]{"GET", "POST"}) {
            var response = request(api, method, "/api/data", null, null, null);
            assertEquals(401, response.statusCode());
            assertTrue(response.headers().firstValue("www-authenticate").orElseThrow().startsWith("Bearer"));
        }
    }

    @Test
    void expiredAndMalformedTokensAreRejected() throws Exception {
        long userId = store.findUser("alice").id();
        String expired = new Tokens(key, Clock.offset(Clock.systemUTC(), Duration.ofMinutes(-16))).issue(userId);
        for (String token : new String[]{expired, "invalid-token"}) {
            assertEquals(401, request(api, "GET", "/api/data", token, null, null).statusCode());
        }
    }

    @Test
    void listsOnlyOwnerNotesAndEscapesHtmlInBothResponses() throws Exception {
        String alice = token("alice");
        String bob = token("bob");
        var created = request(api, "POST", "/api/data", alice, "application/json",
            JSON.writeValueAsString(Map.of("title", "<draft> & quote", "body", "User's text")));
        assertEquals(201, created.statusCode());
        JsonNode note = json(created);
        assertEquals("&lt;draft&gt; &amp; quote", note.get("title").asText());
        assertEquals("User&#39;s text", note.get("body").asText());

        var list = request(api, "GET", "/api/data", alice, null, null);
        assertEquals(200, list.statusCode());
        assertEquals("nosniff", list.headers().firstValue("x-content-type-options").orElseThrow());
        assertEquals(note, json(list).get("items").get(0));
        var other = request(api, "GET", "/api/data", bob, null, null);
        assertEquals(0, json(other).get("items").size());
    }

    @Test
    void rejectsMalformedAndOversizedJson() throws Exception {
        String token = token("alice");
        assertEquals(400, request(api, "POST", "/api/data", token, "application/json", "{").statusCode());
        assertEquals(415, request(api, "POST", "/api/data", token, "text/plain", "text").statusCode());
        assertEquals(413, request(api, "POST", "/api/data", token, "application/json", "x".repeat(16_385)).statusCode());
        String withDuplicate = "{\"title\":\"one\",\"title\":\"two\",\"body\":\"note\"}";
        assertEquals(400, request(api, "POST", "/api/data", token, "application/json", withDuplicate).statusCode());
    }

    @Test
    void rateLimitsLoginAttemptsByAddress() throws Exception {
        try (NotesApi limited = new NotesApi(store, new Tokens(key, Clock.systemUTC()), 0)) {
            limited.start();
            for (int attempt = 0; attempt < 10; attempt++) {
                assertEquals(400, login(limited, "!", PASSWORD).statusCode());
            }
            var response = login(limited, "alice", PASSWORD);
            assertEquals(429, response.statusCode());
            assertTrue(response.headers().firstValue("retry-after").isPresent());
        }
    }

    private static String token(String username) throws Exception {
        var response = login(api, username, PASSWORD);
        assertEquals(200, response.statusCode());
        return json(response).get("access_token").asText();
    }

    private static HttpResponse<String> login(NotesApi server, String username, String password) throws Exception {
        return request(server, "POST", "/auth/login", null, "application/json",
            JSON.writeValueAsString(Map.of("username", username, "password", password)));
    }

    private static HttpResponse<String> request(NotesApi server, String method, String path, String token,
                                                String mediaType, String body) throws Exception {
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + server.port() + path))
            .timeout(Duration.ofSeconds(10))
            .method(method, body == null ? HttpRequest.BodyPublishers.noBody() : HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            request.header("Authorization", "Bearer " + token);
        }
        if (mediaType != null) {
            request.header("Content-Type", mediaType);
        }
        return CLIENT.send(request.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static JsonNode json(HttpResponse<String> response) throws Exception {
        return JSON.readTree(response.body());
    }
}
