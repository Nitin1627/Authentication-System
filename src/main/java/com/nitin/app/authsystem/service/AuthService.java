package com.nitin.app.authsystem.service;

import com.auth.app.dto.AuthDTOs;
import com.auth.app.entity.User;
import com.auth.app.repository.UserRepository;
import com.auth.app.security.JwtService;
import jakarta.transaction.Transactional;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.Set;

@Slf4j
@Service
public class AuthService {

    @Autowired private UserRepository       userRepository;
    @Autowired private PasswordEncoder      passwordEncoder;
    @Autowired private JwtService           jwtService;
    @Autowired private AuthenticationManager authenticationManager;
    @Autowired private UserDetailsService   userDetailsService;

    @Value("${jwt.refresh-token-expiry}")
    private long refreshTokenExpiryMs;

    // ═══════════════════════════════════════════════════════════
    //  REGISTER
    // ═══════════════════════════════════════════════════════════
    @Transactional
    public AuthDTOs.AuthResponse register(AuthDTOs.RegisterRequest request) {

        // ── Validate uniqueness ────────────────────────────────
        if (userRepository.existsByUsername(request.getUsername())) {
            throw new RuntimeException("Username '" + request.getUsername() + "' is already taken.");
        }
        if (userRepository.existsByEmail(request.getEmail())) {
            throw new RuntimeException("Email '" + request.getEmail() + "' is already registered.");
        }

        // ── Create user ────────────────────────────────────────
        User user = User.builder()
                .username(request.getUsername())
                .email(request.getEmail())
                // ★ HASH the password — never store plain text
                .password(passwordEncoder.encode(request.getPassword()))
                .roles(Set.of("ROLE_USER"))    // default role
                .enabled(true)
                .build();

        User saved = userRepository.save(user);
        log.info("🆕  New user registered: {}", saved.getUsername());

        // ── Generate tokens ────────────────────────────────────
        return generateAndSaveTokens(saved);
    }

    // ═══════════════════════════════════════════════════════════
    //  LOGIN
    // ═══════════════════════════════════════════════════════════
    @Transactional
    public AuthDTOs.AuthResponse login(AuthDTOs.LoginRequest request) {

        // authenticate() does two things:
        //   1. Calls UserDetailsService.loadUserByUsername() → load from DB
        //   2. Checks the password with BCrypt
        // If wrong → throws BadCredentialsException automatically
        try {
            authenticationManager.authenticate(
                    new UsernamePasswordAuthenticationToken(
                            request.getIdentifier(),
                            request.getPassword()
                    )
            );
        } catch (BadCredentialsException e) {
            // Intentionally vague — don't tell attackers if username exists
            throw new RuntimeException("Invalid username/email or password.");
        }

        // Authentication passed — load the user entity
        User user = userRepository.findByUsernameOrEmail(request.getIdentifier())
                .orElseThrow(() -> new RuntimeException("User not found."));

        if (!user.isEnabled()) {
            throw new RuntimeException("Account is disabled. Contact support.");
        }

        // Record login time
        userRepository.updateLastLogin(user.getId(), LocalDateTime.now());

        log.info("✅  Login: {}", user.getUsername());
        return generateAndSaveTokens(user);
    }

    // ═══════════════════════════════════════════════════════════
    //  REFRESH TOKEN
    //  Client sends the refresh token → we give back a new access token
    //  This way users stay logged in without re-entering password
    //
    //  FLOW:
    //  Access token expires (15 min)
    //    → Client sends refresh token to /api/auth/refresh
    //    → Server validates refresh token (signature + DB check)
    //    → Server issues NEW access token
    //    → Client stores new access token and continues
    // ═══════════════════════════════════════════════════════════
    @Transactional
    public AuthDTOs.AuthResponse refresh(AuthDTOs.RefreshRequest request) {

        String refreshToken = request.getRefreshToken();

        // ── Extract username from refresh token ───────────────
        String username;
        try {
            username = jwtService.extractUsername(refreshToken);
        } catch (Exception e) {
            throw new RuntimeException("Invalid refresh token.");
        }

        // ── Look up user and verify DB-stored refresh token ───
        // We store the refresh token in DB so we can REVOKE it
        // (e.g., user logs out, admin bans user)
        User user = userRepository.findByRefreshToken(refreshToken)
                .orElseThrow(() -> new RuntimeException(
                        "Refresh token not found or already revoked."));

        // ── Check if refresh token has expired in DB ──────────
        if (user.getRefreshTokenExpiry() != null &&
                user.getRefreshTokenExpiry().isBefore(LocalDateTime.now())) {
            throw new RuntimeException("Refresh token expired. Please login again.");
        }

        // ── Verify the username matches ────────────────────────
        if (!user.getUsername().equals(username)) {
            throw new RuntimeException("Token mismatch.");
        }

        // ── Issue fresh tokens (rotate refresh token for security) ──
        log.info("🔄  Token refreshed for: {}", user.getUsername());
        return generateAndSaveTokens(user);
    }

    // ═══════════════════════════════════════════════════════════
    //  LOGOUT — revoke the refresh token from DB
    // ═══════════════════════════════════════════════════════════
    @Transactional
    public void logout(String username) {
        userRepository.findByUsername(username).ifPresent(user -> {
            userRepository.revokeRefreshToken(user.getId());
            log.info("👋  Logged out: {}", username);
        });
        // Note: the ACCESS token still exists but will expire on its own (15 min)
        // For immediate invalidation: add an in-memory token blacklist (Redis set)
    }

    // ═══════════════════════════════════════════════════════════
    //  CHANGE PASSWORD
    // ═══════════════════════════════════════════════════════════
    @Transactional
    public void changePassword(String username,
                               AuthDTOs.ChangePasswordRequest request) {

        User user = userRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("User not found."));

        // Verify current password
        if (!passwordEncoder.matches(request.getCurrentPassword(), user.getPassword())) {
            throw new RuntimeException("Current password is incorrect.");
        }

        // Hash and save new password
        user.setPassword(passwordEncoder.encode(request.getNewPassword()));

        // Revoke refresh token — force re-login on all devices
        user.setRefreshToken(null);
        user.setRefreshTokenExpiry(null);

        userRepository.save(user);
        log.info("🔑  Password changed for: {}", username);
    }

    // ═══════════════════════════════════════════════════════════
    //  HELPER — generate both tokens and save refresh to DB
    // ═══════════════════════════════════════════════════════════
    private AuthDTOs.AuthResponse generateAndSaveTokens(User user) {
        UserDetails userDetails = userDetailsService.loadUserByUsername(user.getUsername());

        // Generate both tokens
        String accessToken  = jwtService.generateAccessToken(userDetails);
        String refreshToken = jwtService.generateRefreshToken(userDetails);

        // Save refresh token to DB (so we can revoke it later)
        LocalDateTime refreshExpiry = LocalDateTime.now()
                .plusSeconds(refreshTokenExpiryMs / 1000);
        userRepository.updateRefreshToken(user.getId(), refreshToken, refreshExpiry);

        return AuthDTOs.AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .tokenType("Bearer")
                .expiresIn(jwtService.getAccessTokenExpiryMs())
                .userId(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .roles(user.getRoles())
                .build();
    }
}
