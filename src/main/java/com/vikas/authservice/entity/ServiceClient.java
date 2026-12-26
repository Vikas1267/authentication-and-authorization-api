package com.vikas.authservice.entity;

import jakarta.persistence.*;
import java.time.Instant;
import java.util.Arrays;
import java.util.Set;
import java.util.stream.Collectors;

@Entity
@Table(name = "service_clients", indexes = {
        @Index(name = "idx_service_client_id", columnList = "client_id", unique = true)
})
public class ServiceClient {

    public enum ClientType {
        CONFIDENTIAL,
        PUBLIC
    }

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "client_id", nullable = false, unique = true, length = 100)
    private String clientId;

    @Column(length = 120)
    private String clientSecretHash;

    @Column(nullable = false, length = 120)
    private String clientName;

    @Enumerated(EnumType.STRING)
    @Column(nullable = false, length = 20)
    private ClientType clientType;

    @Column(nullable = false, length = 255)
    private String allowedGrantTypes;

    @Column(length = 1000)
    private String redirectUris;

    @Column(length = 500)
    private String allowedScopes;

    @Column(length = 500)
    private String allowedAudiences;

    @Column(nullable = false)
    private boolean enabled = true;

    @Column(nullable = false, updatable = false)
    private Instant createdAt;

    public ServiceClient() {}

    @PrePersist
    protected void onCreate() {
        if (this.createdAt == null) {
            this.createdAt = Instant.now();
        }
    }

    public Set<String> getGrantTypesSet() {
        return splitCsv(allowedGrantTypes);
    }

    public Set<String> getRedirectUrisSet() {
        return splitCsv(redirectUris);
    }

    public Set<String> getAllowedScopesSet() {
        return splitCsv(allowedScopes);
    }

    public Set<String> getAllowedAudiencesSet() {
        return splitCsv(allowedAudiences);
    }

    private Set<String> splitCsv(String raw) {
        if (raw == null || raw.isBlank()) {
            return Set.of();
        }
        return Arrays.stream(raw.split("[,\\s]+"))
                .map(String::trim)
                .filter(s -> !s.isEmpty())
                .collect(Collectors.toSet());
    }

    public Long getId() { return id; }
    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }
    public String getClientSecretHash() { return clientSecretHash; }
    public void setClientSecretHash(String clientSecretHash) { this.clientSecretHash = clientSecretHash; }
    public String getClientName() { return clientName; }
    public void setClientName(String clientName) { this.clientName = clientName; }
    public ClientType getClientType() { return clientType; }
    public void setClientType(ClientType clientType) { this.clientType = clientType; }
    public String getAllowedGrantTypes() { return allowedGrantTypes; }
    public void setAllowedGrantTypes(String allowedGrantTypes) { this.allowedGrantTypes = allowedGrantTypes; }
    public String getRedirectUris() { return redirectUris; }
    public void setRedirectUris(String redirectUris) { this.redirectUris = redirectUris; }
    public String getAllowedScopes() { return allowedScopes; }
    public void setAllowedScopes(String allowedScopes) { this.allowedScopes = allowedScopes; }
    public String getAllowedAudiences() { return allowedAudiences; }
    public void setAllowedAudiences(String allowedAudiences) { this.allowedAudiences = allowedAudiences; }
    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }
    public Instant getCreatedAt() { return createdAt; }
}
