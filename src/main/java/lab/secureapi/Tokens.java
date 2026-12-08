package lab.secureapi;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;
import java.util.OptionalLong;

final class Tokens {
    static final Duration LIFETIME = Duration.ofMinutes(15);
    private static final String ISSUER = "secure-rest-api";
    private static final String AUDIENCE = "secure-rest-api-client";
    private final MACSigner signer;
    private final MACVerifier verifier;
    private final Clock clock;

    Tokens(String hexKey, Clock clock) throws JOSEException {
        if (hexKey == null || !hexKey.matches("[0-9a-fA-F]{64}")) {
            throw new IllegalArgumentException("JWT_SECRET must be a randomly generated 64-character hexadecimal string.");
        }
        byte[] key = HexFormat.of().parseHex(hexKey);
        signer = new MACSigner(key);
        verifier = new MACVerifier(key);
        this.clock = clock;
    }

    String issue(long userId) throws JOSEException {
        Instant now = clock.instant();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
            .subject(Long.toString(userId))
            .issuer(ISSUER)
            .audience(AUDIENCE)
            .issueTime(Date.from(now))
            .expirationTime(Date.from(now.plus(LIFETIME)))
            .build();
        SignedJWT token = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
        token.sign(signer);
        return token.serialize();
    }

    OptionalLong subject(String value) {
        if (value.length() > 4096) {
            return OptionalLong.empty();
        }
        try {
            SignedJWT token = SignedJWT.parse(value);
            if (!JWSAlgorithm.HS256.equals(token.getHeader().getAlgorithm()) || !token.verify(verifier)) {
                return OptionalLong.empty();
            }
            JWTClaimsSet claims = token.getJWTClaimsSet();
            Instant now = clock.instant();
            Date issued = claims.getIssueTime();
            Date expires = claims.getExpirationTime();
            if (!ISSUER.equals(claims.getIssuer()) || !List.of(AUDIENCE).equals(claims.getAudience())
                || issued == null || expires == null || issued.toInstant().isAfter(now)
                || !expires.toInstant().isAfter(now) || !expires.after(issued)
                || expires.toInstant().isAfter(issued.toInstant().plus(LIFETIME))) {
                return OptionalLong.empty();
            }
            long userId = Long.parseLong(claims.getSubject());
            return userId > 0 ? OptionalLong.of(userId) : OptionalLong.empty();
        } catch (ParseException | JOSEException | NumberFormatException exception) {
            return OptionalLong.empty();
        }
    }
}
