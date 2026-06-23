package com.example.bai1;

import com.example.bai1.security.jwt.JwtUtils;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import org.junit.jupiter.api.Test;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import javax.crypto.SecretKey;
import static org.junit.jupiter.api.Assertions.*;

class TokenServiceTest {

    private final JwtUtils jwtUtils = new JwtUtils();

    @Test
    void testGenerateAndValidateToken() {
        String username = "testuser";
        String token = jwtUtils.generateTokenFromUsername(username);

        assertNotNull(token);
        assertTrue(jwtUtils.validateJwtToken(token));
        assertEquals(username, jwtUtils.getUserNameFromJwtToken(token));
    }

    @Test
    void testTokenExpirationTime() {
        String username = "testuser";
        
        long beforeTime = System.currentTimeMillis();
        String token = jwtUtils.generateTokenFromUsername(username);
        long afterTime = System.currentTimeMillis();

        SecretKey key = Keys.hmacShaKeyFor("mySuperSecretKeyForJWTGenerationThatIsAtLeast32BytesLong!".getBytes(StandardCharsets.UTF_8));
        
        Claims claims = Jwts.parserBuilder()
                .setSigningKey(key)
                .build()
                .parseClaimsJws(token)
                .getBody();

        Date expiration = claims.getExpiration();
        Date issuedAt = claims.getIssuedAt();

        assertNotNull(expiration);
        assertNotNull(issuedAt);

        // Difference between expiration and issuedAt should be exactly JWT_EXPIRATION_MS (15 minutes)
        long duration = expiration.getTime() - issuedAt.getTime();
        assertEquals(JwtUtils.JWT_EXPIRATION_MS, duration, "Token expiration duration should be exactly 15 minutes");

        // The issuedAt time should be between beforeTime and afterTime (with a small grace period for execution jitter)
        assertTrue(issuedAt.getTime() >= beforeTime - 2000, "IssuedAt should be around creation time");
        assertTrue(issuedAt.getTime() <= afterTime + 2000, "IssuedAt should be around creation time");
    }

    @Test
    void testInvalidToken() {
        assertFalse(jwtUtils.validateJwtToken("invalidToken"));
        assertFalse(jwtUtils.validateJwtToken(""));
        assertFalse(jwtUtils.validateJwtToken(null));
    }
}
