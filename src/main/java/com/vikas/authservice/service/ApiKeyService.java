package com.vikas.authservice.service;

import com.vikas.authservice.dto.AdminDtos.*;
import com.vikas.authservice.entity.ApiKey;
import com.vikas.authservice.exception.AuthExceptions.InvalidClientException;
import com.vikas.authservice.exception.AuthExceptions.ResourceNotFoundException;
import com.vikas.authservice.repository.ApiKeyRepository;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
public class ApiKeyService {

    private static final String KEY_PREFIX = "ak_live_";

    private final ApiKeyRepository apiKeyRepository;
    private final AuditService auditService;

    public ApiKeyService(ApiKeyRepository apiKeyRepository, AuditService auditService) {
        this.apiKeyRepository = apiKeyRepository;
        this.auditService = auditService;
    }

    @Transactional
    public ApiKeyCreatedResponse createApiKey(CreateApiKeyRequest request, String actor, String ip, String ua) {
        String rawSecret = KEY_PREFIX + TokenHashUtil.generateOpaqueToken(24);
        String prefix = rawSecret.substring(0, Math.min(14, rawSecret.length()));

        ApiKey key = new ApiKey();
        key.setName(request.name().trim());
        key.setKeyPrefix(prefix);
        key.setKeyHash(TokenHashUtil.sha256Hex(rawSecret));
        key.setScopes(request.scopes().trim());
        if (request.expiresInDays() != null && request.expiresInDays() > 0) {
            key.setExpiresAt(Instant.now().plus(request.expiresInDays(), ChronoUnit.DAYS));
        }

        ApiKey saved = apiKeyRepository.save(key);
        auditService.log("ADMIN_API_KEY_CREATED", actor, null, ip, ua, true,
                "Created API key prefix=" + prefix + " name=" + saved.getName());
        return new ApiKeyCreatedResponse(toResponse(saved), rawSecret);
    }

    @Transactional(readOnly = true)
    public Page<ApiKeyResponse> listApiKeys(Pageable pageable) {
        return apiKeyRepository.findAll(pageable).map(this::toResponse);
    }

    @Transactional
    public void revokeApiKey(Long id, String actor, String ip, String ua) {
        ApiKey key = apiKeyRepository.findById(id)
                .orElseThrow(() -> new ResourceNotFoundException("API key not found"));
        key.setEnabled(false);
        apiKeyRepository.save(key);
        auditService.log("ADMIN_API_KEY_REVOKED", actor, null, ip, ua, true,
                "Revoked API key id=" + id + " prefix=" + key.getKeyPrefix());
    }

    @Transactional
    public ApiKey authenticateApiKey(String rawKey) {
        if (rawKey == null || rawKey.isBlank()) {
            throw new InvalidClientException("Missing API key");
        }
        ApiKey key = apiKeyRepository.findByKeyHash(TokenHashUtil.sha256Hex(rawKey.trim()))
                .orElseThrow(() -> new InvalidClientException("Invalid API key"));
        if (!key.isEnabled()) {
            throw new InvalidClientException("API key is revoked");
        }
        if (key.getExpiresAt() != null && key.getExpiresAt().isBefore(Instant.now())) {
            throw new InvalidClientException("API key has expired");
        }
        key.setLastUsedAt(Instant.now());
        return apiKeyRepository.save(key);
    }

    private ApiKeyResponse toResponse(ApiKey k) {
        return new ApiKeyResponse(
                k.getId(),
                k.getName(),
                k.getKeyPrefix(),
                k.getScopes(),
                k.isEnabled(),
                k.getExpiresAt(),
                k.getLastUsedAt(),
                k.getCreatedAt()
        );
    }
}
