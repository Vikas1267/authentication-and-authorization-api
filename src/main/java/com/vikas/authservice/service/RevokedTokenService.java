package com.vikas.authservice.service;

import com.vikas.authservice.entity.RevokedToken;
import com.vikas.authservice.repository.RevokedTokenRepository;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.Optional;

@Service
public class RevokedTokenService {

    private final RevokedTokenRepository repository;
    private final TokenStateCacheService cacheService;

    public RevokedTokenService(RevokedTokenRepository repository, TokenStateCacheService cacheService) {
        this.repository = repository;
        this.cacheService = cacheService;
    }

    @Transactional
    public void revokeAccessToken(String jti, String issuer, String subject, Instant expiresAt, String reason) {
        if (jti == null || jti.isBlank() || issuer == null || issuer.isBlank()) {
            return;
        }
        cacheService.markJtiRevoked(jti, issuer);
        if (!repository.existsByJtiAndIssuer(jti, issuer)) {
            repository.save(new RevokedToken(jti, issuer, subject, expiresAt, reason));
        }
    }

    @Transactional(readOnly = true)
    public boolean isRevoked(String jti, String issuer) {
        if (jti == null || issuer == null) {
            return true;
        }
        Optional<Boolean> cached = cacheService.getCachedRevocation(jti, issuer);
        if (cached.isPresent()) {
            return cached.get();
        }
        boolean revoked = repository.existsByJtiAndIssuer(jti, issuer);
        cacheService.cacheRevocationStatus(jti, issuer, revoked);
        return revoked;
    }

    @Scheduled(fixedDelay = 300_000)
    @Transactional
    public void purgeExpired() {
        repository.deleteExpiredBefore(Instant.now());
    }
}
