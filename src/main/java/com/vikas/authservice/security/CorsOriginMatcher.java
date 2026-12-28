package com.vikas.authservice.security;

import org.springframework.web.cors.CorsConfiguration;

import java.util.List;

/**
 * Normalizes and evaluates configured CORS origin patterns consistently across
 * HTTP CORS preflight filters and browser cookie origin checks.
 */
public final class CorsOriginMatcher {

    private CorsOriginMatcher() {}

    public static List<String> filterSafePatterns(List<String> rawPatterns) {
        if (rawPatterns == null || rawPatterns.isEmpty()) {
            return List.of();
        }
        return rawPatterns.stream()
                .filter(CorsOriginMatcher::isSafeOriginPattern)
                .map(String::trim)
                .toList();
    }

    public static boolean isOriginAllowed(List<String> configuredPatterns, String candidateOrigin) {
        if (candidateOrigin == null || candidateOrigin.isBlank()) {
            return false;
        }
        String normalized = candidateOrigin.trim();
        if ("null".equalsIgnoreCase(normalized)) {
            return false;
        }
        List<String> safePatterns = filterSafePatterns(configuredPatterns);
        if (safePatterns.isEmpty()) {
            return false;
        }
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOriginPatterns(safePatterns);
        return config.checkOrigin(normalized) != null;
    }

    private static boolean isSafeOriginPattern(String raw) {
        if (raw == null) {
            return false;
        }
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || "*".equals(trimmed) || "null".equalsIgnoreCase(trimmed)) {
            return false;
        }
        int schemeIdx = trimmed.indexOf("://");
        if (schemeIdx <= 0) {
            return false;
        }
        String scheme = trimmed.substring(0, schemeIdx);
        String authority = trimmed.substring(schemeIdx + 3);
        // Reject wildcard schemes (*://...) and hostless wildcards (https://*)
        return !scheme.contains("*") && !authority.isEmpty() && !"*".equals(authority);
    }
}
