package com.nitin.app.authsystem.dto;

import jakarta.validation.constraints.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.Set;

public class AuthDTOs {

    // ══════════════════════════════════════════════════════════
    //  REGISTER REQUEST  →  POST /api/auth/register
    // ══════════════════════════════════════════════════════════
    @Data @Builder @NoArgsConstructor @AllArgsConstructor
    public static class RegisterRequest {

        @NotBlank(message = "Username is required")
        @Size(min = 3, max = 30, message = "Username must be 3–30 characters")
        @Pattern(regexp = "^[a-zA-Z0-9_]+$",
                message = "Username: only letters, numbers and underscore")
        private String username;

        @NotBlank(message = "Email is required")
        @Email(message = "Enter a valid email address")
        private String email;

        @NotBlank(message = "Password is required")
        @Size(min = 8, message = "Password must be at least 8 characters")
        // Require at least 1 letter and 1 number
        @Pattern(regexp = "^(?=.*[A-Za-z])(?=.*\\d).+$",
                message = "Password must contain at least one letter and one number")
        private String password;
    }

    // ══════════════════════════════════════════════════════════
    //  LOGIN REQUEST  →  POST /api/auth/login
    //  Accept username OR email in the identifier field
    // ══════════════════════════════════════════════════════════
    @Data @Builder @NoArgsConstructor @AllArgsConstructor
    public static class LoginRequest {

        @NotBlank(message = "Username or email is required")
        private String identifier;   // username OR email

        @NotBlank(message = "Password is required")
        private String password;
    }

    // ══════════════════════════════════════════════════════════
    //  AUTH RESPONSE  ←  returned after login or register
    // ══════════════════════════════════════════════════════════
    @Data @Builder @NoArgsConstructor @AllArgsConstructor
    public static class AuthResponse {
        private String       accessToken;         // short-lived JWT
        private String       refreshToken;        // long-lived refresh JWT
        private String       tokenType = "Bearer";
        private long         expiresIn;           // milliseconds until access token expires
        private Long         userId;
        private String       username;
        private String       email;
        private Set<String>  roles;
    }

    // ══════════════════════════════════════════════════════════
    //  REFRESH TOKEN REQUEST  →  POST /api/auth/refresh
    // ══════════════════════════════════════════════════════════
    @Data @Builder @NoArgsConstructor @AllArgsConstructor
    public static class RefreshRequest {
        @NotBlank(message = "Refresh token is required")
        private String refreshToken;
    }

    // ══════════════════════════════════════════════════════════
    //  USER PROFILE RESPONSE  ←  GET /api/user/me
    // ══════════════════════════════════════════════════════════
    @Data @Builder @NoArgsConstructor @AllArgsConstructor
    public static class UserProfile {
        private Long          id;
        private String        username;
        private String        email;
        private Set<String>   roles;
        private LocalDateTime createdAt;
        private LocalDateTime lastLogin;
    }

    // ══════════════════════════════════════════════════════════
    //  CHANGE PASSWORD REQUEST  →  POST /api/user/change-password
    // ══════════════════════════════════════════════════════════
    @Data @Builder @NoArgsConstructor @AllArgsConstructor
    public static class ChangePasswordRequest {
        @NotBlank private String currentPassword;
        @NotBlank @Size(min = 8) private String newPassword;
    }
}
