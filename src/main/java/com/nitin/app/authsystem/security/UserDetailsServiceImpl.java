package com.nitin.app.authsystem.security;


import com.auth.app.entity.User;
import com.auth.app.repository.UserRepository;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import java.util.stream.Collectors;

// ─────────────────────────────────────────────────────────────────
//  UserDetailsService is a Spring Security interface with ONE method:
//    loadUserByUsername(String username) → UserDetails
//
//  Spring Security calls this automatically during authentication.
//  We implement it to load users from OUR database.
//
//  UserDetails is another Spring Security interface that holds:
//    - username
//    - password (hashed)
//    - authorities (roles)
//    - isEnabled, isAccountNonLocked, etc.
// ─────────────────────────────────────────────────────────────────

@Service
public class UserDetailsServiceImpl implements UserDetailsService {

    @Autowired
    private UserRepository userRepository;

    @Override
    public UserDetails loadUserByUsername(String username)
            throws UsernameNotFoundException {

        // Try to find user by username OR email (flexible login)
        User user = userRepository.findByUsernameOrEmail(username)
                .orElseThrow(() -> new UsernameNotFoundException(
                        "User not found: " + username));

        // Convert our User entity roles into Spring Security GrantedAuthority
        // "ROLE_USER" → SimpleGrantedAuthority("ROLE_USER")
        var authorities = user.getRoles().stream()
                .map(SimpleGrantedAuthority::new)
                .collect(Collectors.toSet());

        // Spring Security's built-in User class implements UserDetails
        // org.springframework.security.core.userdetails.User
        return org.springframework.security.core.userdetails.User
                .withUsername(user.getUsername())
                .password(user.getPassword())      // already BCrypt hashed
                .authorities(authorities)
                .accountExpired(false)
                .accountLocked(false)
                .credentialsExpired(false)
                .disabled(!user.isEnabled())       // blocked if banned
                .build();
    }
}
