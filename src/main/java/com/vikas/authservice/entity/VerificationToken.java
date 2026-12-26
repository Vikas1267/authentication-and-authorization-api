package com.vikas.authservice.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "verification_tokens", indexes = {
        @Index(name = "idx_verification_token_hash", columnList = "token_hash", unique = true),
        @Index(name = "idx_verification_user_type", columnList = "user_id,token_type")
})
public class VerificationToken {

    public enum TokenType {
        EMAIL_VERIFICATION,
        PASSWORD_RESET
    }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "token_hash", nullable = false, unique = true, length = 64)
    private String tokenHash;

    @Enumerated(EnumType.STRING)
    @Column(name = "token_type", nullable = false, length = 32)
    private TokenType tokenType;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(nullable = false)
    private Instant expiresAt;

    private Instant usedAt;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    public VerificationToken() {}

    public VerificationToken(String tokenHash, TokenType tokenType, User user, Instant expiresAt) {
        this.tokenHash = tokenHash;
        this.tokenType = tokenType;
        this.user = user;
        this.expiresAt = expiresAt;
        this.createdAt = Instant.now();
    }

    public Long getId() { return id; }
    public String getTokenHash() { return tokenHash; }
    public TokenType getTokenType() { return tokenType; }
    public User getUser() { return user; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getUsedAt() { return usedAt; }
    public void setUsedAt(Instant usedAt) { this.usedAt = usedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
