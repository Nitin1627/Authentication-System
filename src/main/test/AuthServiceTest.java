package com.auth.app.service;

import com.auth.app.dto.AuthDTOs;
import com.auth.app.entity.User;
import com.auth.app.repository.UserRepository;
import com.auth.app.security.JwtService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.MockitoAnnotations;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

class AuthServiceTest {

    @Mock private UserRepository      userRepository;
    @Mock private PasswordEncoder     passwordEncoder;
    @Mock private JwtService          jwtService;
    @Mock private AuthenticationManager authManager;
    @Mock private UserDetailsService  userDetailsService;

    @InjectMocks
    private AuthService authService;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
    }

    // ── REGISTER TESTS ────────────────────────────────────────

    @Test
    @DisplayName("Register with new username and email should succeed")
    void register_success() {
        // Arrange
        when(userRepository.existsByUsername("nitin")).thenReturn(false);
        when(userRepository.existsByEmail("nitin@test.com")).thenReturn(false);
        when(passwordEncoder.encode(anyString())).thenReturn("$2a$10$hashedpassword");
        when(userRepository.save(any(User.class))).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            u.setId(1L);
            return u;
        });

        var userDetailsMock = mock(org.springframework.security.core.userdetails.UserDetails.class);
        when(userDetailsMock.getUsername()).thenReturn("nitin");
        when(userDetailsMock.getAuthorities()).thenReturn(java.util.Collections.emptySet());
        when(userDetailsService.loadUserByUsername("nitin")).thenReturn(userDetailsMock);
        when(jwtService.generateAccessToken(any())).thenReturn("access.token.here");
        when(jwtService.generateRefreshToken(any())).thenReturn("refresh.token.here");
        when(jwtService.getAccessTokenExpiryMs()).thenReturn(900000L);

        // Act
        var request = AuthDTOs.RegisterRequest.builder()
                .username("nitin")
                .email("nitin@test.com")
                .password("password123")
                .build();
        AuthDTOs.AuthResponse response = authService.register(request);

        // Assert
        assertNotNull(response);
        assertEquals("nitin", response.getUsername());
        assertEquals("access.token.here", response.getAccessToken());
        verify(userRepository).save(any(User.class));
    }

    @Test
    @DisplayName("Register with existing username should throw exception")
    void register_duplicateUsername_throws() {
        when(userRepository.existsByUsername("nitin")).thenReturn(true);  // already exists

        var request = AuthDTOs.RegisterRequest.builder()
                .username("nitin").email("new@test.com").password("pass1234")
                .build();

        RuntimeException ex = assertThrows(RuntimeException.class,
                () -> authService.register(request));
        assertTrue(ex.getMessage().contains("already taken"));
        verify(userRepository, never()).save(any());  // should NOT have saved
    }

    @Test
    @DisplayName("Register with existing email should throw exception")
    void register_duplicateEmail_throws() {
        when(userRepository.existsByUsername("newuser")).thenReturn(false);
        when(userRepository.existsByEmail("used@test.com")).thenReturn(true);

        var request = AuthDTOs.RegisterRequest.builder()
                .username("newuser").email("used@test.com").password("pass1234")
                .build();

        RuntimeException ex = assertThrows(RuntimeException.class,
                () -> authService.register(request));
        assertTrue(ex.getMessage().contains("already registered"));
    }

    // ── JWT TOKEN TESTS ───────────────────────────────────────

    @Test
    @DisplayName("Registered user should get both access and refresh tokens")
    void register_returnsBothTokens() {
        when(userRepository.existsByUsername(any())).thenReturn(false);
        when(userRepository.existsByEmail(any())).thenReturn(false);
        when(passwordEncoder.encode(any())).thenReturn("hashed");
        when(userRepository.save(any())).thenAnswer(i -> {
            User u = i.getArgument(0); u.setId(1L); return u;
        });

        var ud = mock(org.springframework.security.core.userdetails.UserDetails.class);
        when(ud.getUsername()).thenReturn("user");
        when(ud.getAuthorities()).thenReturn(java.util.Collections.emptySet());
        when(userDetailsService.loadUserByUsername(any())).thenReturn(ud);
        when(jwtService.generateAccessToken(any())).thenReturn("acc");
        when(jwtService.generateRefreshToken(any())).thenReturn("ref");
        when(jwtService.getAccessTokenExpiryMs()).thenReturn(900000L);

        var response = authService.register(
                AuthDTOs.RegisterRequest.builder()
                        .username("user").email("u@t.com").password("pass123a")
                        .build());

        assertNotNull(response.getAccessToken(),  "Access token should not be null");
        assertNotNull(response.getRefreshToken(), "Refresh token should not be null");
        assertEquals("Bearer", response.getTokenType());
    }

    @Test
    @DisplayName("Password should be encoded, never stored plain")
    void register_passwordIsHashed() {
        when(userRepository.existsByUsername(any())).thenReturn(false);
        when(userRepository.existsByEmail(any())).thenReturn(false);
        when(passwordEncoder.encode("mypassword123"))
                .thenReturn("$2a$10$hashedValue");

        when(userRepository.save(any())).thenAnswer(inv -> {
            User u = inv.getArgument(0);
            // Verify the saved user has hashed password, NOT plain text
            assertNotEquals("mypassword123", u.getPassword());
            assertEquals("$2a$10$hashedValue", u.getPassword());
            u.setId(1L);
            return u;
        });

        var ud = mock(org.springframework.security.core.userdetails.UserDetails.class);
        when(ud.getUsername()).thenReturn("testuser");
        when(ud.getAuthorities()).thenReturn(java.util.Collections.emptySet());
        when(userDetailsService.loadUserByUsername(any())).thenReturn(ud);
        when(jwtService.generateAccessToken(any())).thenReturn("tok");
        when(jwtService.generateRefreshToken(any())).thenReturn("ref");

        authService.register(AuthDTOs.RegisterRequest.builder()
                .username("testuser").email("t@t.com").password("mypassword123")
                .build());

        verify(passwordEncoder).encode("mypassword123");
    }
}