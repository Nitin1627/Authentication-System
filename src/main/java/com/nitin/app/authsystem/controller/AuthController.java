package com.nitin.app.authsystem.controller;

import com.auth.app.dto.AuthDTOs;
import com.auth.app.service.AuthService;
import jakarta.validation.Valid;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

// ─────────────────────────────────────────────────────────────────
//  PUBLIC AUTH ENDPOINTS — no JWT required to access these
//  (configured as .permitAll() in SecurityConfig)
// ─────────────────────────────────────────────────────────────────

@Slf4j
@RestController
@RequestMapping("/api/auth")
@CrossOrigin(origins = "*")
public class AuthController {

    @Autowired
    private AuthService authService;

    // ── POST /api/auth/register ───────────────────────────────
    @PostMapping("/register")
    public ResponseEntity<AuthDTOs.AuthResponse> register(
            @Valid @RequestBody AuthDTOs.RegisterRequest request) {

        AuthDTOs.AuthResponse response = authService.register(request);
        return ResponseEntity.status(HttpStatus.CREATED).body(response);
    }

    // ── POST /api/auth/login ──────────────────────────────────
    @PostMapping("/login")
    public ResponseEntity<AuthDTOs.AuthResponse> login(
            @Valid @RequestBody AuthDTOs.LoginRequest request) {

        AuthDTOs.AuthResponse response = authService.login(request);
        return ResponseEntity.ok(response);
    }

    // ── POST /api/auth/refresh ────────────────────────────────
    // Get a new access token using your refresh token
    @PostMapping("/refresh")
    public ResponseEntity<AuthDTOs.AuthResponse> refresh(
            @Valid @RequestBody AuthDTOs.RefreshRequest request) {

        AuthDTOs.AuthResponse response = authService.refresh(request);
        return ResponseEntity.ok(response);
    }

    // ── POST /api/auth/logout ─────────────────────────────────
    // Requires valid JWT (authenticated) — revokes refresh token
    @PostMapping("/logout")
    public ResponseEntity<Map<String, String>> logout(
            // @AuthenticationPrincipal → Spring injects the current logged-in user
            // This is the UserDetails object that JwtAuthFilter put in SecurityContext
            @AuthenticationPrincipal UserDetails userDetails) {

        authService.logout(userDetails.getUsername());
        return ResponseEntity.ok(Map.of("message", "✅ Logged out successfully."));
    }
}
