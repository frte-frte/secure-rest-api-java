package lab.secureapi;

import com.nimbusds.jose.JOSEException;
import java.io.Console;
import java.io.IOException;
import java.nio.file.Path;
import java.sql.SQLIntegrityConstraintViolationException;
import java.sql.SQLException;
import java.time.Clock;
import java.util.Arrays;

public final class Main {
    private Main() {}

    public static void main(String[] args) throws IOException, SQLException, JOSEException {
        Path database = Path.of(System.getenv().getOrDefault("NOTES_DATABASE", "instance/notes"));
        if (args.length == 2 && "create-user".equals(args[0])) {
            createUser(database, args[1]);
            return;
        }
        if (args.length != 0) {
            throw new IllegalArgumentException("Usage: java -jar secure-notes-api-1.0.0.jar [create-user <username>]");
        }

        Tokens tokens = new Tokens(System.getenv("JWT_SECRET"), Clock.systemUTC());
        int port = Integer.parseInt(System.getenv().getOrDefault("NOTES_PORT", "8080"));
        NotesApi api = new NotesApi(new NotesStore(database), tokens, port);
        Runtime.getRuntime().addShutdownHook(new Thread(api::close));
        api.start();
        System.out.println("Listening on http://127.0.0.1:" + api.port());
    }

    private static void createUser(Path database, String username) throws IOException, SQLException {
        if (!Passwords.validUsername(username)) {
            throw new IllegalArgumentException("Username must contain 3 to 64 ASCII letters, digits, dots, underscores or hyphens.");
        }
        Console console = System.console();
        if (console == null) {
            throw new IllegalStateException("Use an interactive terminal to enter the password privately.");
        }
        char[] password = console.readPassword("Password: ");
        char[] repeated = console.readPassword("Confirm password: ");
        try {
            if (password == null || !Arrays.equals(password, repeated)) {
                throw new IllegalArgumentException("Passwords do not match.");
            }
            if (Character.codePointCount(password, 0, password.length) < 12) {
                throw new IllegalArgumentException("Password must contain at least 12 characters.");
            }
            byte[] encoded = Passwords.encode(password);
            try {
                new NotesStore(database).createUser(username, Passwords.hash(encoded));
            } catch (SQLIntegrityConstraintViolationException duplicate) {
                throw new IllegalArgumentException("Username already exists.");
            } finally {
                Arrays.fill(encoded, (byte) 0);
            }
            console.printf("User created.%n");
        } finally {
            if (password != null) {
                Arrays.fill(password, '\0');
            }
            if (repeated != null) {
                Arrays.fill(repeated, '\0');
            }
        }
    }
}
