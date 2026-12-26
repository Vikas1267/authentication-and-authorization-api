package com.vikas.authservice.repository;

import com.vikas.authservice.entity.User;
import com.vikas.authservice.entity.VerificationToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;

public interface VerificationTokenRepository extends JpaRepository<VerificationToken, Long> {

    Optional<VerificationToken> findByTokenHashAndTokenType(String tokenHash, VerificationToken.TokenType tokenType);

    @Modifying
    @Query("UPDATE VerificationToken vt SET vt.usedAt = :now WHERE vt.user = :user AND vt.tokenType = :type AND vt.usedAt IS NULL")
    int invalidateUnusedByUserAndType(@Param("user") User user, @Param("type") VerificationToken.TokenType type, @Param("now") Instant now);
}
