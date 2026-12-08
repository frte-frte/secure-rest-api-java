package lab.secureapi;

import at.favre.lib.crypto.bcrypt.BCrypt;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.regex.Pattern;

final class Passwords {
    private static final Pattern USERNAME = Pattern.compile("[A-Za-z0-9_.-]{3,64}");
    private static final int BCRYPT_COST = 12;

    private Passwords() {}

    static boolean validUsername(String value) {
        return value != null && USERNAME.matcher(value).matches();
    }

    static byte[] encode(char[] password) {
        for (char character : password) {
            if (character == '\0') {
                throw new IllegalArgumentException("Password contains a NUL character.");
            }
        }
        try {
            ByteBuffer encoded = StandardCharsets.UTF_8.newEncoder().encode(CharBuffer.wrap(password));
            try {
                if (encoded.remaining() == 0 || encoded.remaining() > 72) {
                    throw new IllegalArgumentException("Password must fit in 1 to 72 UTF-8 bytes.");
                }
                byte[] bytes = new byte[encoded.remaining()];
                encoded.get(bytes);
                return bytes;
            } finally {
                Arrays.fill(encoded.array(), (byte) 0);
            }
        } catch (CharacterCodingException exception) {
            throw new IllegalArgumentException("Password must be valid Unicode.", exception);
        }
    }

    static String hash(byte[] password) {
        return new String(BCrypt.withDefaults().hash(BCRYPT_COST, password), StandardCharsets.US_ASCII);
    }

    static boolean matches(byte[] password, String hash) {
        return BCrypt.verifyer().verify(password, hash.getBytes(StandardCharsets.US_ASCII)).verified;
    }
}
