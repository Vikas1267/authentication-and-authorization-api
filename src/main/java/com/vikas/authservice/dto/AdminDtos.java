package com.vikas.authservice.dto;

import com.vikas.authservice.entity.ServiceClient;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;

import java.time.Instant;
import java.util.List;
import java.util.Set;

public final class AdminDtos {

    private AdminDtos() {}

    public record AssignRolesRequest(
            @NotEmpty(message = "At least one role name is required")
            Set<String> roles
    ) {}

    public record UpdateUserStatusRequest(
            Boolean enabled,
            Boolean accountLocked,
            Boolean revokeAllSessions
    ) {}

    public record CreateRoleRequest(
            @NotBlank(message = "Role name is required")
            String name,
            String description,
            Set<String> permissions
    ) {}

    public record RoleResponse(
            Long id,
            String name,
            String description,
            List<String> permissions
    ) {}

    public record PermissionResponse(
            Long id,
            String name,
            String description
    ) {}

    public record CreateClientRequest(
            @NotBlank(message = "clientId is required")
            String clientId,
            @NotBlank(message = "clientName is required")
            String clientName,
            @NotNull(message = "clientType is required")
            ServiceClient.ClientType clientType,
            @NotBlank(message = "allowedGrantTypes is required")
            String allowedGrantTypes,
            String redirectUris,
            String allowedScopes,
            String allowedAudiences
    ) {}

    public record ClientResponse(
            String clientId,
            String clientName,
            ServiceClient.ClientType clientType,
            String allowedGrantTypes,
            String redirectUris,
            String allowedScopes,
            String allowedAudiences,
            boolean enabled,
            Instant createdAt
    ) {}

    public record ClientCreatedResponse(
            ClientResponse client,
            String clientSecret
    ) {}

    public record AuditLogResponse(
            Long id,
            String eventType,
            String username,
            String userPublicId,
            String ipAddress,
            String userAgent,
            boolean success,
            String details,
            Instant timestamp
    ) {}

    public record DashboardSummaryResponse(
            String adminUsername,
            long totalUsers,
            long activeRefreshSessions,
            long registeredClients,
            long totalRoles,
            List<String> activeSigningKeyIds
    ) {}

    public record RotateKeyResponse(
            String newActiveKeyId,
            List<String> retainedVerificationKeyIds
    ) {}

    public record CreateApiKeyRequest(
            @NotBlank(message = "API key name is required")
            String name,
            @NotBlank(message = "Scopes are required (e.g. 'introspect authorize')")
            String scopes,
            Integer expiresInDays
    ) {}

    public record ApiKeyResponse(
            Long id,
            String name,
            String keyPrefix,
            String scopes,
            boolean enabled,
            Instant expiresAt,
            Instant lastUsedAt,
            Instant createdAt
    ) {}

    public record ApiKeyCreatedResponse(
            ApiKeyResponse apiKey,
            String rawKey
    ) {}
}
