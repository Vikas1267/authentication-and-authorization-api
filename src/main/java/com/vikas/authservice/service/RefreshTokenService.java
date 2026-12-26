package com.vikas.authservice.service;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.dto.SessionResponse;
import com.vikas.authservice.entity.RefreshToken;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.AccountDisabledException;
import com.vikas.authservice.exception.AuthExceptions.AccountLockedException;
import com.vikas.authservice.exception.AuthExceptions.InvalidTokenException;
import com.vikas.authservice.exception.AuthExceptions.TokenReuseDetectedException;
import com.vikas.authservice.repository.RefreshTokenRepository;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

@Service
public class RefreshTokenService {

    private final RefreshTokenRepository repository;
    private final AuthProperties authProperties;
    private final AuditService auditService;

    public RefreshTokenService(
            RefreshTokenRepository repository,
            AuthProperties authProperties,
            AuditService auditService
    ) {
        this.repository = repository;
        this.authProperties = authProperties;
        this.auditService = auditService;
    }

    public record IssuedRefreshToken(String rawToken, RefreshToken entity) {}

    @Transactional
    public IssuedRefreshToken createRefreshToken(User user, String clientId, String ipAddress, String userAgent) {
        enforceMaxSessionsPerUser(user);
        return createTokenInFamily(user, UUID.randomUUID().toString(), clientId, ipAddress, userAgent);
    }

    private void enforceMaxSessionsPerUser(User user) {
        int maxSessions = Math.max(1, authProperties.getSecurity().getMaxActiveSessionsPerUser());
        List<RefreshToken> active = repository
                .findByUserAndRevokedFalseAndExpiryDateAfterOrderByCreatedAtDesc(user, Instant.now());
        if (active.size() >= maxSessions) {
            Instant now = Instant.now();
            for (int i = maxSessions - 1; i < active.size(); i++) {
                repository.revokeFamily(active.get(i).getFamilyId(), now, "MAX_SESSIONS_EXCEEDED");
            }
        }
    }

    @Transactional
    public IssuedRefreshToken createTokenInFamily(
            User user,
            String familyId,
            String clientId,
            String ipAddress,
            String userAgent
    ) {
        String rawToken = TokenHashUtil.generateOpaqueToken(32);
        String tokenHash = TokenHashUtil.sha256Hex(rawToken);

        RefreshToken entity = new RefreshToken();
        entity.setUser(user);
        entity.setTokenHash(tokenHash);
        entity.setFamilyId(familyId);
        entity.setClientId(clientId);
        entity.setExpiryDate(Instant.now().plusSeconds(authProperties.getJwt().getRefreshTokenExpirationSeconds()));
        entity.setIpAddress(ipAddress);
        entity.setUserAgent(truncateUa(userAgent));
        entity.setLastUsedAt(Instant.now());

        RefreshToken saved = repository.save(entity);
        return new IssuedRefreshToken(rawToken, saved);
    }

    @Transactional(noRollbackFor = {TokenReuseDetectedException.class, InvalidTokenException.class})
    public IssuedRefreshToken rotateRefreshToken(String rawToken, String ipAddress, String userAgent) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new InvalidTokenException("Refresh token is required");
        }
        String hash = TokenHashUtil.sha256Hex(rawToken);
        RefreshToken current = repository.findByTokenHash(hash)
                .orElseThrow(() -> new InvalidTokenException("Invalid refresh token"));

        Instant now = Instant.now();
        User user = current.getUser();

        // Revoking the entire token family shuts down compromised sessions on token replay.
        if (current.isRevoked()) {
            if ("ROTATED".equals(current.getRevokedReason())) {
                repository.revokeFamily(current.getFamilyId(), now, "REUSE_DETECTED");
                auditService.log(
                        "TOKEN_REUSE_DETECTED",
                        user.getUsername(),
                        user.getPublicId(),
                        ipAddress,
                        userAgent,
                        false,
                        "Replayed rotated refresh token; revoked session family " + current.getFamilyId()
                );
                throw new TokenReuseDetectedException("Refresh token reuse detected. Session family has been revoked.");
            }
            throw new InvalidTokenException("Refresh token has been revoked");
        }

        if (current.getExpiryDate().isBefore(now)) {
            current.setRevoked(true);
            current.setRevokedAt(now);
            current.setRevokedReason("EXPIRED");
            repository.save(current);
            throw new InvalidTokenException("Refresh token has expired");
        }

        if (!user.isEnabled()) {
            throw new AccountDisabledException("Account is disabled");
        }
        if (user.isCurrentlyLocked()) {
            throw new AccountLockedException("Account is temporarily locked");
        }

        IssuedRefreshToken next = createTokenInFamily(
                user,
                current.getFamilyId(),
                current.getClientId(),
                ipAddress,
                userAgent
        );

        current.setRevoked(true);
        current.setRevokedAt(now);
        current.setRevokedReason("ROTATED");
        current.setLastUsedAt(now);
        current.setReplacedByTokenHash(next.entity().getTokenHash());
        repository.save(current);

        return next;
    }

    @Transactional
    public boolean revokeByRawToken(String rawToken, String reason) {
        if (rawToken == null || rawToken.isBlank()) {
            return false;
        }
        String hash = TokenHashUtil.sha256Hex(rawToken);
        return repository.findByTokenHash(hash).map(rt -> {
            if (!rt.isRevoked()) {
                rt.setRevoked(true);
                rt.setRevokedAt(Instant.now());
                rt.setRevokedReason(reason);
                repository.save(rt);
            }
            return true;
        }).orElse(false);
    }

    @Transactional
    public int revokeFamily(String familyId, String reason) {
        if (familyId == null || familyId.isBlank()) {
            return 0;
        }
        return repository.revokeFamily(familyId, Instant.now(), reason);
    }

    @Transactional
    public int revokeFamilyForUser(String familyId, User user, String reason) {
        return repository.revokeFamilyForUser(familyId, user, Instant.now(), reason);
    }

    @Transactional
    public int revokeAllByUser(User user, String reason) {
        return repository.revokeAllByUser(user, Instant.now(), reason);
    }

    @Transactional(readOnly = true)
    public List<SessionResponse> getActiveSessions(User user) {
        return repository.findByUserAndRevokedFalseAndExpiryDateAfterOrderByCreatedAtDesc(user, Instant.now())
                .stream()
                .map(rt -> new SessionResponse(
                        rt.getFamilyId(),
                        rt.getClientId(),
                        rt.getIpAddress(),
                        rt.getUserAgent(),
                        rt.getCreatedAt(),
                        rt.getLastUsedAt(),
                        rt.getExpiryDate()
                ))
                .toList();
    }

    @Scheduled(fixedDelay = 3_600_000)
    @Transactional
    public void purgeExpired() {
        repository.deleteExpiredBefore(Instant.now().minusSeconds(86400));
    }

    private String truncateUa(String ua) {
        if (ua == null) return null;
        return ua.length() > 250 ? ua.substring(0, 250) : ua;
    }
}
