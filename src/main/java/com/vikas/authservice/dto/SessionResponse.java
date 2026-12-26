package com.vikas.authservice.dto;

import java.time.Instant;

public record SessionResponse(
        String sessionId,
        String clientId,
        String ipAddress,
        String userAgent,
        Instant createdAt,
        Instant lastUsedAt,
        Instant expiresAt
) {}
