package com.vikas.authservice.dto;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.time.Instant;
import java.util.List;

@JsonInclude(JsonInclude.Include.NON_NULL)
public record AuthorizeCheckResponse(
        boolean authenticated,
        boolean authorized,
        String reason,
        String subject,
        String subjectType,
        String username,
        String email,
        String clientId,
        List<String> roles,
        List<String> permissions,
        List<String> scopes,
        List<String> audiences,
        Instant expiresAt
) {}
