package com.vikas.authservice.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "revoked_tokens", indexes = {
        @Index(name = "idx_revoked_jti", columnList = "jti", unique = true),
        @Index(name = "idx_revoked_expires_at", columnList = "expires_at")
})
public class RevokedToken {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 64)
    private String jti;

    @Column(nullable = false, length = 255)
    private String issuer;

    @Column(length = 100)
    private String subject;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(nullable = false)
    private Instant revokedAt;

    @Column(length = 64)
    private String reason;

    public RevokedToken() {}

    public RevokedToken(String jti, String issuer, String subject, Instant expiresAt, String reason) {
        this.jti = jti;
        this.issuer = issuer;
        this.subject = subject;
        this.expiresAt = expiresAt;
        this.revokedAt = Instant.now();
        this.reason = reason;
    }

    public Long getId() { return id; }
    public String getJti() { return jti; }
    public String getIssuer() { return issuer; }
    public String getSubject() { return subject; }
    public Instant getExpiresAt() { return expiresAt; }
    public Instant getRevokedAt() { return revokedAt; }
    public String getReason() { return reason; }
}
