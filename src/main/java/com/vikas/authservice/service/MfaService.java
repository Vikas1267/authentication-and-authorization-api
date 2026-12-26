package com.vikas.authservice.service;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.dto.LoginResponse;
import com.vikas.authservice.dto.MfaDtos.*;
import com.vikas.authservice.entity.MfaRecoveryCode;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.*;
import com.vikas.authservice.repository.MfaRecoveryCodeRepository;
import com.vikas.authservice.repository.UserRepository;
import com.vikas.authservice.security.JwtService;
import com.vikas.authservice.security.RateLimiter;
import com.vikas.authservice.security.SecretEncryptionUtil;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;

@Service
public class MfaService {

    private static final int RECOVERY_CODE_COUNT = 8;
    private static final String RECOVERY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

    private final UserRepository userRepository;
    private final MfaRecoveryCodeRepository recoveryCodeRepository;
    private final TotpService totpService;
    private final SecretEncryptionUtil secretEncryptionUtil;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final RevokedTokenService revokedTokenService;
    private final TokenStateCacheService tokenStateCacheService;
    private final RateLimiter rateLimiter;
    private final AuditService auditService;
    private final AuthProperties authProperties;
    private final SecureRandom secureRandom = new SecureRandom();

    public MfaService(
            UserRepository userRepository,
            MfaRecoveryCodeRepository recoveryCodeRepository,
            TotpService totpService,
            SecretEncryptionUtil secretEncryptionUtil,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            RefreshTokenService refreshTokenService,
            RevokedTokenService revokedTokenService,
            TokenStateCacheService tokenStateCacheService,
            RateLimiter rateLimiter,
            AuditService auditService,
            AuthProperties authProperties
    ) {
        this.userRepository = userRepository;
        this.recoveryCodeRepository = recoveryCodeRepository;
        this.totpService = totpService;
        this.secretEncryptionUtil = secretEncryptionUtil;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.revokedTokenService = revokedTokenService;
        this.tokenStateCacheService = tokenStateCacheService;
        this.rateLimiter = rateLimiter;
        this.auditService = auditService;
        this.authProperties = authProperties;
    }

    @Transactional
    public MfaSetupResponse setupMfa(String username) {
        User user = userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        if (user.isMfaEnabled()) {
            throw new ConflictException("MFA is already enabled for this account");
        }
        String base32Secret = totpService.generateBase32Secret();
        user.setMfaPendingSecretEncrypted(secretEncryptionUtil.encrypt(base32Secret));
        userRepository.save(user);

        String uri = totpService.buildOtpAuthUri("AuthService", user.getUsername(), base32Secret);
        return new MfaSetupResponse(base32Secret, uri);
    }

    @Transactional
    public MfaEnabledResponse enableMfa(String username, EnableMfaRequest request, String ip, String ua) {
        User user = userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));

        if (!passwordEncoder.matches(request.currentPassword(), user.getPassword())) {
            throw new AuthenticationFailedException("Current password is incorrect");
        }
        if (user.isMfaEnabled()) {
            throw new ConflictException("MFA is already enabled");
        }
        if (user.getMfaPendingSecretEncrypted() == null) {
            throw new BadRequestException("MFA_NOT_INITIALIZED", "Call /auth/mfa/setup before enabling MFA");
        }

        String secret = secretEncryptionUtil.decrypt(user.getMfaPendingSecretEncrypted());
        OptionalLong step = totpService.findMatchingStep(secret, request.code(), Instant.now());
        if (step.isEmpty()) {
            throw new AuthenticationFailedException("Invalid TOTP verification code");
        }

        user.setMfaSecretEncrypted(user.getMfaPendingSecretEncrypted());
        user.setMfaPendingSecretEncrypted(null);
        user.setMfaEnabled(true);
        user.setMfaLastUsedStep(step.getAsLong());
        userRepository.save(user);

        List<String> recoveryCodes = generateAndStoreRecoveryCodes(user);
        auditService.log("MFA_ENABLED", user.getUsername(), user.getPublicId(), ip, ua, true,
                "TOTP MFA enabled with " + recoveryCodes.size() + " recovery codes");
        return new MfaEnabledResponse(true, recoveryCodes);
    }

    @Transactional(noRollbackFor = {AuthenticationFailedException.class, InvalidTokenException.class})
    public LoginResponse verifyMfaChallenge(VerifyMfaRequest request, String ip, String ua) {
        JwtService.ParsedMfaChallenge challenge = jwtService.parseAndValidateMfaChallenge(request.mfaToken());
        if (revokedTokenService.isRevoked(challenge.jti(), authProperties.getJwt().getIssuer())) {
            throw new InvalidTokenException("MFA challenge token has already been used");
        }

        // Strict per-account rate limiting on 6-digit TOTP verification to prevent brute force
        var limitDecision = rateLimiter.tryConsume("mfa-acct:" + challenge.subject(), 6);
        if (!limitDecision.allowed()) {
            throw new ApiExceptionGuard(limitDecision.retryAfterSeconds());
        }

        User user = userRepository.findByPublicId(challenge.subject())
                .orElseThrow(() -> new InvalidTokenException("Account no longer exists"));
        if (!user.isEnabled()) {
            throw new AccountDisabledException("Account is disabled");
        }
        if (user.isCurrentlyLocked()) {
            throw new AccountLockedException("Account is temporarily locked");
        }
        if (!user.isMfaEnabled() || user.getMfaSecretEncrypted() == null) {
            throw new BadRequestException("MFA_NOT_ENABLED", "MFA is not enabled for this account");
        }

        boolean verified = false;
        String method = "totp";
        String secret = secretEncryptionUtil.decrypt(user.getMfaSecretEncrypted());
        OptionalLong matchedStep = totpService.findMatchingStep(secret, request.code(), Instant.now());

        if (matchedStep.isPresent()) {
            long step = matchedStep.getAsLong();
            // Prevent replay of same TOTP code within the 30s time window
            if (user.getMfaLastUsedStep() != null && step <= user.getMfaLastUsedStep()) {
                auditService.log("MFA_REPLAY_REJECTED", user.getUsername(), user.getPublicId(), ip, ua, false,
                        "Rejected replayed TOTP step=" + step);
                throw new AuthenticationFailedException("TOTP code already used; wait for next code");
            }
            user.setMfaLastUsedStep(step);
            verified = true;
        } else if (consumeRecoveryCode(user, request.code())) {
            verified = true;
            method = "recovery_code";
        }

        if (!verified) {
            auditService.log("MFA_VERIFY_FAILED", user.getUsername(), user.getPublicId(), ip, ua, false,
                    "Invalid TOTP or recovery code");
            throw new AuthenticationFailedException("Invalid MFA code");
        }

        // Mark MFA challenge token single-use
        revokedTokenService.revokeAccessToken(
                challenge.jti(),
                authProperties.getJwt().getIssuer(),
                user.getPublicId(),
                challenge.expiresAt(),
                "MFA_CONSUMED"
        );

        user.setLastLoginAt(Instant.now());
        User savedUser = userRepository.save(user);

        String accessToken = jwtService.generateUserAccessToken(
                savedUser, challenge.clientId(), null, challenge.audience());
        var refresh = refreshTokenService.createRefreshToken(savedUser, challenge.clientId(), ip, ua);

        auditService.log("LOGIN_SUCCESS_MFA", savedUser.getUsername(), savedUser.getPublicId(), ip, ua, true,
                "MFA verified via " + method + ", session=" + refresh.entity().getFamilyId());

        return new LoginResponse(
                accessToken,
                refresh.rawToken(),
                authProperties.getJwt().getAccessTokenExpirationSeconds(),
                authProperties.getJwt().getRefreshTokenExpirationSeconds(),
                refresh.entity().getFamilyId(),
                UserService.toProfileResponse(savedUser)
        );
    }

    @Transactional
    public void disableMfa(String username, DisableMfaRequest request, String ip, String ua) {
        User user = userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        if (!passwordEncoder.matches(request.currentPassword(), user.getPassword())) {
            throw new AuthenticationFailedException("Current password is incorrect");
        }
        if (!user.isMfaEnabled() || user.getMfaSecretEncrypted() == null) {
            throw new BadRequestException("MFA_NOT_ENABLED", "MFA is not enabled");
        }

        String secret = secretEncryptionUtil.decrypt(user.getMfaSecretEncrypted());
        boolean totpOk = totpService.findMatchingStep(secret, request.code(), Instant.now()).isPresent();
        if (!totpOk && !consumeRecoveryCode(user, request.code())) {
            throw new AuthenticationFailedException("Invalid MFA code");
        }

        user.setMfaEnabled(false);
        user.setMfaSecretEncrypted(null);
        user.setMfaPendingSecretEncrypted(null);
        user.setMfaLastUsedStep(null);
        user.setTokenVersion(user.getTokenVersion() + 1);
        userRepository.save(user);
        tokenStateCacheService.evictUserState(user.getPublicId());
        recoveryCodeRepository.deleteByUser(user);

        auditService.log("MFA_DISABLED", user.getUsername(), user.getPublicId(), ip, ua, true, "MFA disabled");
    }

    @Transactional
    public MfaEnabledResponse regenerateRecoveryCodes(String username, EnableMfaRequest request, String ip, String ua) {
        User user = userRepository.findByUsernameIgnoreCase(username)
                .orElseThrow(() -> new ResourceNotFoundException("User not found"));
        if (!passwordEncoder.matches(request.currentPassword(), user.getPassword())) {
            throw new AuthenticationFailedException("Current password is incorrect");
        }
        if (!user.isMfaEnabled() || user.getMfaSecretEncrypted() == null) {
            throw new BadRequestException("MFA_NOT_ENABLED", "MFA is not enabled");
        }
        String secret = secretEncryptionUtil.decrypt(user.getMfaSecretEncrypted());
        if (totpService.findMatchingStep(secret, request.code(), Instant.now()).isEmpty()) {
            throw new AuthenticationFailedException("Invalid TOTP code");
        }

        List<String> codes = generateAndStoreRecoveryCodes(user);
        auditService.log("MFA_RECOVERY_REGENERATED", user.getUsername(), user.getPublicId(), ip, ua, true,
                "Regenerated " + codes.size() + " recovery codes");
        return new MfaEnabledResponse(true, codes);
    }

    private List<String> generateAndStoreRecoveryCodes(User user) {
        recoveryCodeRepository.deleteByUser(user);
        List<String> rawCodes = new ArrayList<>(RECOVERY_CODE_COUNT);
        List<MfaRecoveryCode> entities = new ArrayList<>(RECOVERY_CODE_COUNT);

        for (int i = 0; i < RECOVERY_CODE_COUNT; i++) {
            String raw = generateFormattedRecoveryCode();
            String normalized = normalizeRecoveryCode(raw);
            rawCodes.add(raw);
            entities.add(new MfaRecoveryCode(user, TokenHashUtil.sha256Hex(normalized)));
        }
        recoveryCodeRepository.saveAll(entities);
        return rawCodes;
    }

    private boolean consumeRecoveryCode(User user, String submitted) {
        String normalized = normalizeRecoveryCode(submitted);
        if (normalized.length() < 8) {
            return false;
        }
        String candidateHash = TokenHashUtil.sha256Hex(normalized);
        for (MfaRecoveryCode rc : recoveryCodeRepository.findByUserAndUsedFalse(user)) {
            if (rc.getCodeHash().equals(candidateHash)) {
                rc.setUsed(true);
                rc.setUsedAt(Instant.now());
                recoveryCodeRepository.save(rc);
                return true;
            }
        }
        return false;
    }

    private String generateFormattedRecoveryCode() {
        StringBuilder sb = new StringBuilder(9);
        for (int i = 0; i < 8; i++) {
            if (i == 4) sb.append('-');
            sb.append(RECOVERY_ALPHABET.charAt(secureRandom.nextInt(RECOVERY_ALPHABET.length())));
        }
        return sb.toString();
    }

    private String normalizeRecoveryCode(String raw) {
        return raw == null ? "" : raw.trim().replace("-", "").replaceAll("\\s+", "").toUpperCase(Locale.ROOT);
    }

    private static class ApiExceptionGuard extends com.vikas.authservice.exception.ApiException {
        ApiExceptionGuard(long retryAfterSeconds) {
            super(org.springframework.http.HttpStatus.TOO_MANY_REQUESTS,
                    "RATE_LIMIT_EXCEEDED",
                    "Too many MFA verification attempts. Retry in " + retryAfterSeconds + "s.");
        }
    }
}
