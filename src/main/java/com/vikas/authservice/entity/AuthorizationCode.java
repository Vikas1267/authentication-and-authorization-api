package com.vikas.authservice.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "authorization_codes", indexes = {
        @Index(name = "idx_auth_code_hash", columnList = "code_hash", unique = true)
})
public class AuthorizationCode {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "code_hash", nullable = false, unique = true, length = 64)
    private String codeHash;

    @Column(nullable = false, length = 100)
    private String clientId;

    @Column(nullable = false, length = 36)
    private String userPublicId;

    @Column(nullable = false, length = 500)
    private String redirectUri;

    @Column(length = 500)
    private String scope;

    @Column(length = 255)
    private String audience;

    @Column(nullable = false, length = 128)
    private String codeChallenge;

    @Column(nullable = false, length = 16)
    private String codeChallengeMethod;

    @Column(length = 128)
    private String nonce;

    @Column(nullable = false)
    private Instant expiresAt;

    @Column(nullable = false)
    private boolean used = false;

    @Column(length = 36)
    private String issuedRefreshFamilyId;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    public AuthorizationCode() {}

    @PrePersist
    protected void onCreate() {
        if (this.createdAt == null) {
            this.createdAt = Instant.now();
        }
    }

    public Long getId() { return id; }
    public String getCodeHash() { return codeHash; }
    public void setCodeHash(String codeHash) { this.codeHash = codeHash; }
    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }
    public String getUserPublicId() { return userPublicId; }
    public void setUserPublicId(String userPublicId) { this.userPublicId = userPublicId; }
    public String getRedirectUri() { return redirectUri; }
    public void setRedirectUri(String redirectUri) { this.redirectUri = redirectUri; }
    public String getScope() { return scope; }
    public void setScope(String scope) { this.scope = scope; }
    public String getAudience() { return audience; }
    public void setAudience(String audience) { this.audience = audience; }
    public String getCodeChallenge() { return codeChallenge; }
    public void setCodeChallenge(String codeChallenge) { this.codeChallenge = codeChallenge; }
    public String getCodeChallengeMethod() { return codeChallengeMethod; }
    public void setCodeChallengeMethod(String codeChallengeMethod) { this.codeChallengeMethod = codeChallengeMethod; }
    public String getNonce() { return nonce; }
    public void setNonce(String nonce) { this.nonce = nonce; }
    public Instant getExpiresAt() { return expiresAt; }
    public void setExpiresAt(Instant expiresAt) { this.expiresAt = expiresAt; }
    public boolean isUsed() { return used; }
    public void setUsed(boolean used) { this.used = used; }
    public String getIssuedRefreshFamilyId() { return issuedRefreshFamilyId; }
    public void setIssuedRefreshFamilyId(String issuedRefreshFamilyId) { this.issuedRefreshFamilyId = issuedRefreshFamilyId; }
    public Instant getCreatedAt() { return createdAt; }
}
