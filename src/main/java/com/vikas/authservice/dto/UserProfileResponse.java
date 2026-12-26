package com.vikas.authservice.dto;

import java.time.Instant;
import java.util.List;

public record UserProfileResponse(
        String id,
        String username,
        String email,
        String fullName,
        boolean emailVerified,
        boolean enabled,
        boolean accountLocked,
        boolean mfaEnabled,
        List<String> roles,
        List<String> permissions,
        Instant lastLoginAt,
        Instant createdAt
) {}
