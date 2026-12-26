package com.vikas.authservice.service;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.TimeUnit;

/**
 * Bounded in-memory cache for revoked access-token JTIs and lightweight user auth flags.
 * Mutating operations evict or update affected keys immediately so revocations take effect
 * without waiting for cache expiry.
 */
@Service
public class TokenStateCacheService {

    public record UserAuthState(
            String publicId,
            boolean enabled,
            boolean accountLocked,
            Instant lockedUntil,
            long tokenVersion
    ) {
        public boolean isCurrentlyLocked() {
            if (!accountLocked) {
                return false;
            }
            return lockedUntil == null || lockedUntil.isAfter(Instant.now());
        }
    }

    private final Cache<String, Boolean> revokedJtiCache = Caffeine.newBuilder()
            .maximumSize(100_000)
            .expireAfterWrite(16, TimeUnit.MINUTES)
            .build();

    private final Cache<String, UserAuthState> userAuthStateCache = Caffeine.newBuilder()
            .maximumSize(100_000)
            .expireAfterWrite(5, TimeUnit.MINUTES)
            .build();

    public Optional<Boolean> getCachedRevocation(String jti, String issuer) {
        if (jti == null || issuer == null) {
            return Optional.of(Boolean.TRUE);
        }
        return Optional.ofNullable(revokedJtiCache.getIfPresent(jtiKey(jti, issuer)));
    }

    public void cacheRevocationStatus(String jti, String issuer, boolean revoked) {
        if (jti != null && issuer != null) {
            revokedJtiCache.put(jtiKey(jti, issuer), revoked);
        }
    }

    public void markJtiRevoked(String jti, String issuer) {
        cacheRevocationStatus(jti, issuer, true);
    }

    public Optional<UserAuthState> getCachedUserState(String publicId) {
        if (publicId == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(userAuthStateCache.getIfPresent(publicId));
    }

    public void cacheUserState(UserAuthState state) {
        if (state != null && state.publicId() != null) {
            userAuthStateCache.put(state.publicId(), state);
        }
    }

    public void evictUserState(String publicId) {
        if (publicId != null) {
            userAuthStateCache.invalidate(publicId);
        }
    }

    public void clearAll() {
        revokedJtiCache.invalidateAll();
        userAuthStateCache.invalidateAll();
    }

    private String jtiKey(String jti, String issuer) {
        return jti + "|" + issuer;
    }
}
