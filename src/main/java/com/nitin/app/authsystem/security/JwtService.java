package com.nitin.app.authsystem.security;

import io.jsonwebtoken.*;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.util.Date;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;

// ─────────────────────────────────────────────────────────────────
//  WHAT IS A JWT?
//
//  JWT = JSON Web Token — a self-contained credential
//  It has 3 parts separated by dots:
//
//    eyJhbGciOiJIUzI1NiJ9         ← HEADER  (algorithm)
//    .eyJzdWIiOiJuaXRpbiIsImlhdC  ← PAYLOAD (claims / data)
//    .SflKxwRJSMeKKF2QT4fwpMeJf   ← SIGNATURE (tamper-proof seal)
//
//  PAYLOAD (decoded) looks like:
//  {
//    "sub":   "nitin",           ← subject (username)
//    "roles": ["ROLE_USER"],     ← custom claim
//    "iat":   1705312800,        ← issued at (Unix timestamp)
//    "exp":   1705313700         ← expires at
//  }
//
//  THE SIGNATURE:
//    HMAC_SHA256(base64(header) + "." + base64(payload), SECRET_KEY)
//    If anyone changes the payload → signature becomes invalid
//    Server verifies signature → knows token was not tampered with
//
//  IMPORTANT: JWT payload is Base64 encoded, NOT encrypted
//    Anyone can decode it → NEVER put passwords in JWT!
//    But nobody can FORGE a valid signature without the secret key
// ─────────────────────────────────────────────────────────────────

@Slf4j
@Service
public class JwtService {

    @Value("${jwt.secret-key}")
    private String secretKey;

    @Value("${jwt.access-token-expiry}")
    private long accessTokenExpiry;     // milliseconds

    @Value("${jwt.refresh-token-expiry}")
    private long refreshTokenExpiry;    // milliseconds

    // ═══════════════════════════════════════════════════════════
    //  GENERATE ACCESS TOKEN
    //  Short-lived (15 min) — sent in every API request header
    // ═══════════════════════════════════════════════════════════
    public String generateAccessToken(UserDetails userDetails) {
        // Extra claims to embed in the token payload
        Map<String, Object> extraClaims = new HashMap<>();
        extraClaims.put("roles", userDetails.getAuthorities()
                .stream()
                .map(a -> a.getAuthority())
                .toList());
        extraClaims.put("type", "access");

        return buildToken(extraClaims, userDetails.getUsername(), accessTokenExpiry);
    }

    // ═══════════════════════════════════════════════════════════
    //  GENERATE REFRESH TOKEN
    //  Long-lived (7 days) — used ONLY to get a new access token
    //  Also stored in DB so it can be revoked
    // ═══════════════════════════════════════════════════════════
    public String generateRefreshToken(UserDetails userDetails) {
        Map<String, Object> claims = new HashMap<>();
        claims.put("type", "refresh");
        return buildToken(claims, userDetails.getUsername(), refreshTokenExpiry);
    }

    // ── Core builder (shared by both token types) ─────────────
    private String buildToken(Map<String, Object> extraClaims,
                              String subject,
                              long expiration) {
        return Jwts.builder()
                .claims(extraClaims)            // custom data in payload
                .subject(subject)               // username
                .issuedAt(new Date())           // iat = now
                .expiration(new Date(System.currentTimeMillis() + expiration))
                .signWith(getSigningKey())       // sign with our secret
                .compact();                     // build the final token string
    }

    // ═══════════════════════════════════════════════════════════
    //  VALIDATE TOKEN
    //  Returns true only if BOTH:
    //    1. Token signature is valid (not tampered)
    //    2. Token is not expired
    //    3. Username in token matches the user we loaded from DB
    // ═══════════════════════════════════════════════════════════
    public boolean isTokenValid(String token, UserDetails userDetails) {
        try {
            final String username = extractUsername(token);
            return username.equals(userDetails.getUsername()) && !isTokenExpired(token);
        } catch (JwtException e) {
            log.warn("Invalid JWT: {}", e.getMessage());
            return false;
        }
    }

    // ═══════════════════════════════════════════════════════════
    //  EXTRACT DATA FROM TOKEN
    //  These parse the payload without needing DB access
    //  This is the "self-contained" power of JWTs
    // ═══════════════════════════════════════════════════════════

    // Get the username (subject) from token
    public String extractUsername(String token) {
        return extractClaim(token, Claims::getSubject);
    }

    // Get expiry date from token
    public Date extractExpiration(String token) {
        return extractClaim(token, Claims::getExpiration);
    }

    // Generic claim extractor — pass any function to pull any field
    // e.g. extractClaim(token, claims -> claims.get("roles"))
    public <T> T extractClaim(String token, Function<Claims, T> claimsResolver) {
        final Claims claims = extractAllClaims(token);
        return claimsResolver.apply(claims);
    }

    // Parse and verify the whole token — throws if invalid/expired
    private Claims extractAllClaims(String token) {
        return Jwts.parser()
                .verifyWith(getSigningKey())   // use our secret to verify signature
                .build()
                .parseSignedClaims(token)
                .getPayload();                 // return the payload (claims)
    }

    private boolean isTokenExpired(String token) {
        return extractExpiration(token).before(new Date());
    }

    // ── Build the signing key from the Base64 secret ──────────
    // HMAC-SHA256 requires a key of at least 256 bits
    private SecretKey getSigningKey() {
        byte[] keyBytes = Decoders.BASE64.decode(secretKey);
        return Keys.hmacShaKeyFor(keyBytes);
    }

    // How many milliseconds until a token expires (for response)
    public long getAccessTokenExpiryMs() {
        return accessTokenExpiry;
    }
}