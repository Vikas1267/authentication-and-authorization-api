package com.vikas.authservice.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import org.springframework.stereotype.Component;

import java.security.KeyFactory;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Set;
import java.util.UUID;

@Component
public class RsaSigningKeyStrategy implements SigningKeyStrategy {

    @Override
    public Set<String> supportedAlgorithms() {
        return Set.of("RS256", "PS256");
    }

    @Override
    public JWK generateKey(JWSAlgorithm algorithm) {
        try {
            String kid = "auth-rsa-" + UUID.randomUUID().toString().substring(0, 8);
            return new RSAKeyGenerator(2048)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(algorithm)
                    .keyID(kid)
                    .generate();
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to generate RSA JWK", e);
        }
    }

    @Override
    public JWK loadFromPem(JWSAlgorithm algorithm, String privatePem, String publicPem, String configuredKid) {
        try {
            RSAPublicKey publicKey = parsePublicKey(publicPem);
            RSAPrivateKey privateKey = parsePrivateKey(privatePem);
            if (publicKey.getModulus().bitLength() < 2048) {
                throw new IllegalArgumentException("RSA key modulus must be at least 2048 bits");
            }
            RSAKey temp = new RSAKey.Builder(publicKey)
                    .privateKey(privateKey)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(algorithm)
                    .build();
            String kid = (configuredKid != null && !configuredKid.isBlank())
                    ? configuredKid.trim()
                    : "auth-rsa-" + temp.computeThumbprint().toString().substring(0, 8);
            return new RSAKey.Builder(publicKey)
                    .privateKey(privateKey)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(algorithm)
                    .keyID(kid)
                    .build();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load configured RSA PEM keys", e);
        }
    }

    @Override
    public JWSSigner createSigner(JWK privateKey) throws JOSEException {
        return new RSASSASigner((RSAKey) privateKey);
    }

    @Override
    public JWSVerifier createVerifier(JWK publicKey) throws JOSEException {
        return new RSASSAVerifier(((RSAKey) publicKey).toRSAPublicKey());
    }

    private RSAPublicKey parsePublicKey(String pem) throws Exception {
        String sanitized = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace("\\n", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(sanitized);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(decoded));
    }

    private RSAPrivateKey parsePrivateKey(String pem) throws Exception {
        String sanitized = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replace("\\n", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(sanitized);
        return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(decoded));
    }
}
