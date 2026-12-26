package com.vikas.authservice.security;

import com.vikas.authservice.config.AuthProperties;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Authenticated AES-256-GCM encryption for MFA TOTP secrets stored at rest.
 */
@Component
public class SecretEncryptionUtil {

    private static final Logger log = LoggerFactory.getLogger(SecretEncryptionUtil.class);
    private static final String PREFIX = "v1:";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final AuthProperties authProperties;
    private final Environment environment;
    private final SecureRandom secureRandom = new SecureRandom();
    private SecretKey secretKey;

    public SecretEncryptionUtil(AuthProperties authProperties, Environment environment) {
        this.authProperties = authProperties;
        this.environment = environment;
    }

    @PostConstruct
    void init() {
        String configured = authProperties.getSecurity().getMfaEncryptionKey();
        if (environment.acceptsProfiles(Profiles.of("prod")) && (configured == null || configured.isBlank())) {
            throw new IllegalStateException("Production profile requires MFA_ENCRYPTION_KEY (Base64 32-byte AES key).");
        }
        if (configured != null && !configured.isBlank()) {
            byte[] decoded = Base64.getDecoder().decode(configured.trim());
            if (decoded.length != 32) {
                throw new IllegalArgumentException("MFA_ENCRYPTION_KEY must decode to exactly 32 bytes (256 bits)");
            }
            this.secretKey = new SecretKeySpec(decoded, "AES");
        } else {
            try {
                KeyGenerator keyGen = KeyGenerator.getInstance("AES");
                keyGen.init(256);
                this.secretKey = keyGen.generateKey();
                log.warn("Generated ephemeral AES-256 key for MFA secret encryption. Configure MFA_ENCRYPTION_KEY for persistence across restarts.");
            } catch (Exception e) {
                throw new IllegalStateException("Failed to initialize AES key", e);
            }
        }
    }

    public String encrypt(String plaintext) {
        try {
            byte[] iv = new byte[IV_BYTES];
            secureRandom.nextBytes(iv);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(TAG_BITS, iv));
            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            return PREFIX
                    + Base64.getEncoder().encodeToString(iv)
                    + ":"
                    + Base64.getEncoder().encodeToString(ciphertext);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to encrypt MFA secret", e);
        }
    }

    public String decrypt(String encrypted) {
        if (encrypted == null || !encrypted.startsWith(PREFIX)) {
            throw new IllegalArgumentException("Invalid encrypted secret format");
        }
        try {
            String[] parts = encrypted.substring(PREFIX.length()).split(":");
            if (parts.length != 2) {
                throw new IllegalArgumentException("Malformed encrypted secret");
            }
            byte[] iv = Base64.getDecoder().decode(parts[0]);
            byte[] ciphertext = Base64.getDecoder().decode(parts[1]);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(TAG_BITS, iv));
            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to decrypt MFA secret", e);
        }
    }
}
