package com.nitin.app.authsystem.config;


import com.auth.app.security.JwtAuthFilter;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.dao.DaoAuthenticationProvider;
import org.springframework.security.config.annotation.authentication.configuration.AuthenticationConfiguration;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;

// ─────────────────────────────────────────────────────────────────
//  SECURITY CONFIG — the heart of the whole auth system
//
//  @EnableWebSecurity     → activates Spring Security
//  @EnableMethodSecurity  → enables @PreAuthorize on controller methods
//
//  KEY CONCEPTS:
//
//  SecurityFilterChain:
//    A chain of filters every request passes through.
//    We configure which URLs are public and which need auth.
//
//  SessionCreationPolicy.STATELESS:
//    No HTTP sessions — every request must carry its own JWT.
//    This is the REST API way. No cookies, no sessions stored on server.
//
//  AuthenticationProvider:
//    Tells Spring HOW to authenticate.
//    DaoAuthenticationProvider = load user from DB + verify BCrypt password
//
//  BCryptPasswordEncoder:
//    Industry-standard password hasher.
//    "mypassword" → "$2a$10$..."  (different every time due to random salt)
//    SLOW by design — prevents brute-force attacks
// ─────────────────────────────────────────────────────────────────

@Configuration
@EnableWebSecurity
@EnableMethodSecurity   // enables @PreAuthorize("hasRole('ADMIN')") on methods
public class SecurityConfig {

    @Autowired
    private JwtAuthFilter      jwtAuthFilter;

    @Autowired
    private UserDetailsService userDetailsService;

    // ═══════════════════════════════════════════════════════════
    //  SECURITY FILTER CHAIN
    //  This is where you define WHO can access WHAT
    // ═══════════════════════════════════════════════════════════
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
                // ── Disable CSRF ─────────────────────────────────────
                // CSRF attacks exploit browser sessions/cookies.
                // Since we use JWT (not cookies), CSRF is not needed.
                .csrf(AbstractHttpConfigurer::disable)

                // ── URL Access Rules ──────────────────────────────────
                .authorizeHttpRequests(auth -> auth

                        // PUBLIC routes — anyone can access (no token needed)
                        .requestMatchers(
                                "/api/auth/register",  // create account
                                "/api/auth/login",     // get token
                                "/api/auth/refresh",   // refresh expired token
                                "/api/public/**"       // any public info endpoints
                        ).permitAll()

                        // ADMIN only routes
                        .requestMatchers("/api/admin/**")
                        .hasRole("ADMIN")   // = hasAuthority("ROLE_ADMIN")

                        // MODERATOR or ADMIN
                        .requestMatchers("/api/mod/**")
                        .hasAnyRole("MODERATOR", "ADMIN")

                        // ALL OTHER routes require authentication (any valid token)
                        .anyRequest().authenticated()
                )

                // ── Session Policy ────────────────────────────────────
                // STATELESS = no HttpSession created, no session cookies
                // Every request must include its JWT — server remembers nothing
                .sessionManagement(session ->
                        session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))

                // ── Authentication Provider ───────────────────────────
                .authenticationProvider(authenticationProvider())

                // ── Add our JWT filter ────────────────────────────────
                // Insert JwtAuthFilter BEFORE the default username/password filter
                // So our JWT check runs first on every request
                .addFilterBefore(jwtAuthFilter,
                        UsernamePasswordAuthenticationFilter.class);

        return http.build();
    }

    // ═══════════════════════════════════════════════════════════
    //  AUTHENTICATION PROVIDER
    //  Wires together: user loader + password verifier
    // ═══════════════════════════════════════════════════════════
    @Bean
    public AuthenticationProvider authenticationProvider() {
        DaoAuthenticationProvider provider = new DaoAuthenticationProvider();
        provider.setUserDetailsService(userDetailsService);  // how to load users
        provider.setPasswordEncoder(passwordEncoder());      // how to check passwords
        return provider;
    }

    // ═══════════════════════════════════════════════════════════
    //  PASSWORD ENCODER
    //  BCrypt strength 10 = 2^10 = 1024 iterations
    //  Takes ~100ms to hash — fast for users, brutal for attackers
    // ═══════════════════════════════════════════════════════════
    @Bean
    public PasswordEncoder passwordEncoder() {
        return new BCryptPasswordEncoder(10);
    }

    // ═══════════════════════════════════════════════════════════
    //  AUTHENTICATION MANAGER
    //  Used in AuthService to trigger Spring's auth mechanism
    //  (verifies username + password during login)
    // ═══════════════════════════════════════════════════════════
    @Bean
    public AuthenticationManager authenticationManager(
            AuthenticationConfiguration config) throws Exception {
        return config.getAuthenticationManager();
    }
}
