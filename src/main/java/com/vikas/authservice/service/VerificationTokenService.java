package com.vikas.authservice.service;

import com.vikas.authservice.entity.User;
import com.vikas.authservice.entity.VerificationToken;
import com.vikas.authservice.exception.AuthExceptions.InvalidTokenException;
import com.vikas.authservice.repository.VerificationTokenRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
public class VerificationTokenService {

    private final VerificationTokenRepository repository;

    public VerificationTokenService(VerificationTokenRepository repository) {
        this.repository = repository;
    }

    @Transactional
    public String createToken(User user, VerificationToken.TokenType type, long expirationMinutes) {
        Instant now = Instant.now();
        repository.invalidateUnusedByUserAndType(user, type, now);

        String rawToken = TokenHashUtil.generateOpaqueToken(32);
        String hash = TokenHashUtil.sha256Hex(rawToken);

        VerificationToken token = new VerificationToken(
                hash,
                type,
                user,
                now.plusSeconds(expirationMinutes * 60)
        );
        repository.save(token);
        return rawToken;
    }

    @Transactional
    public User consumeToken(String rawToken, VerificationToken.TokenType expectedType) {
        if (rawToken == null || rawToken.isBlank()) {
            throw new InvalidTokenException("Token is required");
        }
        String hash = TokenHashUtil.sha256Hex(rawToken);
        VerificationToken token = repository.findByTokenHashAndTokenType(hash, expectedType)
                .orElseThrow(() -> new InvalidTokenException("Invalid or unknown token"));

        Instant now = Instant.now();
        if (token.getUsedAt() != null) {
            throw new InvalidTokenException("Token has already been used");
        }
        if (token.getExpiresAt().isBefore(now)) {
            throw new InvalidTokenException("Token has expired");
        }

        token.setUsedAt(now);
        repository.save(token);
        return token.getUser();
    }
}
