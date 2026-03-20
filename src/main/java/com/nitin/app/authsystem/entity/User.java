package com.nitin.app.authsystem.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.Set;

// ─────────────────────────────────────────────────────────────────
//  DB TABLE: users
//
//  id               BIGINT PK
//  username         VARCHAR(30)  UNIQUE
//  email            VARCHAR(100) UNIQUE
//  password         VARCHAR(255) ← BCrypt hash, NEVER plain text
//  roles            → stored in user_roles junction table
//  refresh_token    TEXT  ← stored server-side so we can revoke it
//  enabled          BOOLEAN DEFAULT true
//  created_at       DATETIME
//  last_login       DATETIME
// ─────────────────────────────────────────────────────────────────

@Entity
@Table(name = "users")
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class User {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "username", nullable = false, unique = true, length = 30)
    private String username;

    @Column(name = "email", nullable = false, unique = true, length = 100)
    private String email;

    // ★ NEVER store plain-text password
    // BCryptPasswordEncoder turns "mypassword" into
    // "$2a$10$xn3LI/AjqicFYZFruSwve.681477XaVNaUQbr1gioaWPn4t1KsnmG"
    // It's a one-way hash — you can verify but never reverse it
    @Column(name = "password", nullable = false, length = 255)
    private String password;

    // ── ROLES ────────────────────────────────────────────────
    // @ElementCollection → stores simple values in a separate table
    // Creates: user_roles (user_id, role)
    // Roles: "ROLE_USER", "ROLE_ADMIN", "ROLE_MODERATOR"
    // Spring Security requires the "ROLE_" prefix
    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(name = "user_roles",
            joinColumns = @JoinColumn(name = "user_id"))
    @Column(name = "role")
    private Set<String> roles;

    // ── REFRESH TOKEN ────────────────────────────────────────
    // Stored in DB so we can REVOKE it (logout, security breach)
    // If we only used JWTs, we couldn't invalidate them before expiry
    @Column(name = "refresh_token", columnDefinition = "TEXT")
    private String refreshToken;

    // When the refresh token expires (checked on /refresh)
    @Column(name = "refresh_token_expiry")
    private LocalDateTime refreshTokenExpiry;

    // false = banned / deactivated account
    @Column(name = "enabled", nullable = false)
    private boolean enabled = true;

    @Column(name = "created_at", updatable = false)
    private LocalDateTime createdAt;

    @Column(name = "last_login")
    private LocalDateTime lastLogin;

    @PrePersist
    protected void onCreate() {
        this.createdAt = LocalDateTime.now();
    }
}