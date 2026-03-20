package com.nitin.app.authsystem.controller;

import com.auth.app.dto.AuthDTOs;
import com.auth.app.entity.User;
import com.auth.app.repository.UserRepository;
import com.auth.app.service.AuthService;
import jakarta.validation.Valid;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

// ─────────────────────────────────────────────────────────────────
//  PROTECTED USER ENDPOINTS
//  All routes here require a valid JWT in the Authorization header:
//    Authorization: Bearer eyJhbGciOiJIUzI1NiJ9...
//
//  Without it → Spring Security returns 403 Forbidden automatically
// ─────────────────────────────────────────────────────────────────

@RestController
@RequestMapping("/api/user")
@CrossOrigin(origins = "*")
public class UserController {

    @Autowired private UserRepository userRepository;
    @Autowired private AuthService    authService;

    // ── GET /api/user/me ──────────────────────────────────────
    // Returns the profile of whoever is currently logged in
    // @AuthenticationPrincipal = Spring injects the UserDetails from JWT
    @GetMapping("/me")
    public ResponseEntity<AuthDTOs.UserProfile> getMyProfile(
            @AuthenticationPrincipal UserDetails userDetails) {

        User user = userRepository.findByUsername(userDetails.getUsername())
                .orElseThrow(() -> new RuntimeException("User not found"));

        AuthDTOs.UserProfile profile = AuthDTOs.UserProfile.builder()
                .id(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .roles(user.getRoles())
                .createdAt(user.getCreatedAt())
                .lastLogin(user.getLastLogin())
                .build();

        return ResponseEntity.ok(profile);
    }

    // ── POST /api/user/change-password ────────────────────────
    @PostMapping("/change-password")
    public ResponseEntity<Map<String, String>> changePassword(
            @AuthenticationPrincipal UserDetails userDetails,
            @Valid @RequestBody AuthDTOs.ChangePasswordRequest request) {

        authService.changePassword(userDetails.getUsername(), request);
        return ResponseEntity.ok(Map.of(
                "message", "✅ Password changed. Please login again on all devices."));
    }

    // ── DELETE /api/user/me ───────────────────────────────────
    // User deletes their own account
    @DeleteMapping("/me")
    public ResponseEntity<Map<String, String>> deleteMyAccount(
            @AuthenticationPrincipal UserDetails userDetails) {

        userRepository.findByUsername(userDetails.getUsername())
                .ifPresent(userRepository::delete);
        return ResponseEntity.ok(Map.of("message", "👋 Account deleted."));
    }

    // ─────────────────────────────────────────────────────────────
    //  @PreAuthorize EXAMPLES
    //  @EnableMethodSecurity in SecurityConfig enables these.
    //
    //  hasRole('ADMIN')          → must have ROLE_ADMIN
    //  hasAnyRole('A','B')       → must have ROLE_A or ROLE_B
    //  hasAuthority('PERM_X')    → exact authority string match
    //  isAuthenticated()         → any logged-in user
    //  #username == authentication.name → can only access own resource
    // ─────────────────────────────────────────────────────────────

    // ── GET /api/user/{id} ────────────────────────────────────
    // A user can only view their own profile, unless they're admin
    @GetMapping("/{id}")
    @PreAuthorize("hasRole('ADMIN') or #id == authentication.principal.username")
    public ResponseEntity<AuthDTOs.UserProfile> getUserById(
            @PathVariable Long id,
            @AuthenticationPrincipal UserDetails userDetails) {

        User user = userRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("User not found: " + id));

        return ResponseEntity.ok(AuthDTOs.UserProfile.builder()
                .id(user.getId())
                .username(user.getUsername())
                .email(user.getEmail())
                .roles(user.getRoles())
                .createdAt(user.getCreatedAt())
                .lastLogin(user.getLastLogin())
                .build());
    }
}
