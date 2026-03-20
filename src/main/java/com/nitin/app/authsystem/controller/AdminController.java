package com.nitin.app.authsystem.controller;

package com.auth.app.controller;

import com.auth.app.entity.User;
import com.auth.app.repository.UserRepository;
import jakarta.transaction.Transactional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

// ─────────────────────────────────────────────────────────────────
//  ADMIN ONLY ENDPOINTS
//
//  TWO LAYERS OF PROTECTION:
//  Layer 1 — SecurityConfig:
//    .requestMatchers("/api/admin/**").hasRole("ADMIN")
//    → 403 returned before even reaching controller
//
//  Layer 2 — @PreAuthorize on individual methods:
//    → Fine-grained control per method
//    → Works even if someone misconfigures SecurityConfig
//
//  Both layers together = defense in depth ✅
// ─────────────────────────────────────────────────────────────────

@RestController
@RequestMapping("/api/admin")
@PreAuthorize("hasRole('ADMIN')")    // applies to ALL methods in this controller
@CrossOrigin(origins = "*")
public class AdminController {

    @Autowired
    private UserRepository userRepository;

    // ── GET /api/admin/users ──────────────────────────────────
    // List all users in the system
    @GetMapping("/users")
    public ResponseEntity<List<User>> getAllUsers() {
        // In production: return DTOs, not raw entities (hide passwords etc.)
        List<User> users = userRepository.findAll();
        // Clear sensitive fields before returning
        users.forEach(u -> {
            u.setPassword("[hidden]");
            u.setRefreshToken("[hidden]");
        });
        return ResponseEntity.ok(users);
    }

    // ── GET /api/admin/users/{id} ─────────────────────────────
    @GetMapping("/users/{id}")
    public ResponseEntity<User> getUserById(@PathVariable Long id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("User not found: " + id));
        user.setPassword("[hidden]");
        user.setRefreshToken("[hidden]");
        return ResponseEntity.ok(user);
    }

    // ── PATCH /api/admin/users/{id}/disable ───────────────────
    // Ban / disable a user account
    @PatchMapping("/users/{id}/disable")
    @Transactional
    public ResponseEntity<Map<String, String>> disableUser(@PathVariable Long id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("User not found: " + id));
        user.setEnabled(false);
        user.setRefreshToken(null);   // revoke their session
        userRepository.save(user);
        return ResponseEntity.ok(Map.of("message", "🚫 User disabled: " + user.getUsername()));
    }

    // ── PATCH /api/admin/users/{id}/enable ────────────────────
    @PatchMapping("/users/{id}/enable")
    @Transactional
    public ResponseEntity<Map<String, String>> enableUser(@PathVariable Long id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("User not found: " + id));
        user.setEnabled(true);
        userRepository.save(user);
        return ResponseEntity.ok(Map.of("message", "✅ User enabled: " + user.getUsername()));
    }

    // ── POST /api/admin/users/{id}/make-admin ─────────────────
    // Promote a user to admin
    @PostMapping("/users/{id}/make-admin")
    @Transactional
    public ResponseEntity<Map<String, String>> makeAdmin(@PathVariable Long id) {
        User user = userRepository.findById(id)
                .orElseThrow(() -> new RuntimeException("User not found: " + id));
        user.getRoles().add("ROLE_ADMIN");
        userRepository.save(user);
        return ResponseEntity.ok(Map.of("message", "⭐ " + user.getUsername() + " promoted to admin."));
    }

    // ── GET /api/admin/dashboard ──────────────────────────────
    @GetMapping("/dashboard")
    public ResponseEntity<Map<String, Object>> dashboard() {
        long total   = userRepository.count();
        long enabled = userRepository.findAll().stream().filter(User::isEnabled).count();
        return ResponseEntity.ok(Map.of(
                "totalUsers",   total,
                "activeUsers",  enabled,
                "bannedUsers",  total - enabled,
                "serverStatus", "running"
        ));
    }
}
