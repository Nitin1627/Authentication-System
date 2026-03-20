package com.nitin.app.authsystem.repository;

import com.auth.app.entity.User;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Optional;

@Repository
public interface UserRepository extends JpaRepository<User, Long> {

    Optional<User> findByUsername(String username);

    Optional<User> findByEmail(String email);

    // Used during login — accept either username OR email
    @Query("SELECT u FROM User u WHERE u.username = :identifier OR u.email = :identifier")
    Optional<User> findByUsernameOrEmail(@Param("identifier") String identifier);

    boolean existsByUsername(String username);

    boolean existsByEmail(String email);

    // Find user by their refresh token (used in /refresh endpoint)
    Optional<User> findByRefreshToken(String refreshToken);

    // Save new refresh token + expiry in one atomic query
    @Modifying
    @Query("UPDATE User u SET u.refreshToken = :token, " +
            "u.refreshTokenExpiry = :expiry WHERE u.id = :id")
    void updateRefreshToken(@Param("id")     Long id,
                            @Param("token")  String token,
                            @Param("expiry") LocalDateTime expiry);

    // Clear refresh token on logout (token is revoked)
    @Modifying
    @Query("UPDATE User u SET u.refreshToken = null, " +
            "u.refreshTokenExpiry = null WHERE u.id = :id")
    void revokeRefreshToken(@Param("id") Long id);

    // Update last login timestamp
    @Modifying
    @Query("UPDATE User u SET u.lastLogin = :time WHERE u.id = :id")
    void updateLastLogin(@Param("id") Long id, @Param("time") LocalDateTime time);
}
