package com.vikas.authservice.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "mfa_recovery_codes", indexes = {
        @Index(name = "idx_mfa_recovery_user", columnList = "user_id"),
        @Index(name = "idx_mfa_recovery_hash", columnList = "code_hash")
})
public class MfaRecoveryCode {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(name = "user_id", nullable = false)
    private User user;

    @Column(name = "code_hash", nullable = false, length = 64)
    private String codeHash;

    @Column(nullable = false)
    private boolean used = false;

    private Instant usedAt;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    public MfaRecoveryCode() {}

    public MfaRecoveryCode(User user, String codeHash) {
        this.user = user;
        this.codeHash = codeHash;
        this.createdAt = Instant.now();
    }

    public Long getId() { return id; }
    public User getUser() { return user; }
    public String getCodeHash() { return codeHash; }
    public boolean isUsed() { return used; }
    public void setUsed(boolean used) { this.used = used; }
    public Instant getUsedAt() { return usedAt; }
    public void setUsedAt(Instant usedAt) { this.usedAt = usedAt; }
    public Instant getCreatedAt() { return createdAt; }
}
