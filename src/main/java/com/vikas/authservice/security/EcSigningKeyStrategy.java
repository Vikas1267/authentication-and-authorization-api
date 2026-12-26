package com.vikas.authservice.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.springframework.stereotype.Component;

import java.security.KeyFactory;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;
import java.util.Set;
import java.util.UUID;

@Component
public class EcSigningKeyStrategy implements SigningKeyStrategy {

    @Override
    public Set<String> supportedAlgorithms() {
        return Set.of("ES384");
    }

    @Override
    public JWK generateKey(JWSAlgorithm algorithm) {
        try {
            String kid = "auth-ec-" + UUID.randomUUID().toString().substring(0, 8);
            return new ECKeyGenerator(Curve.P_384)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(algorithm)
                    .keyID(kid)
                    .generate();
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to generate ECDSA P-384 JWK", e);
        }
    }

    @Override
    public JWK loadFromPem(JWSAlgorithm algorithm, String privatePem, String publicPem, String configuredKid) {
        try {
            ECPublicKey publicKey = parsePublicKey(publicPem);
            ECPrivateKey privateKey = parsePrivateKey(privatePem);
            ECKey temp = new ECKey.Builder(Curve.P_384, publicKey)
                    .privateKey(privateKey)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(algorithm)
                    .build();
            String kid = (configuredKid != null && !configuredKid.isBlank())
                    ? configuredKid.trim()
                    : "auth-ec-" + temp.computeThumbprint().toString().substring(0, 8);
            return new ECKey.Builder(Curve.P_384, publicKey)
                    .privateKey(privateKey)
                    .keyUse(KeyUse.SIGNATURE)
                    .algorithm(algorithm)
                    .keyID(kid)
                    .build();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load configured EC PEM keys", e);
        }
    }

    @Override
    public JWSSigner createSigner(JWK privateKey) throws JOSEException {
        return new ECDSASigner((ECKey) privateKey);
    }

    @Override
    public JWSVerifier createVerifier(JWK publicKey) throws JOSEException {
        return new ECDSAVerifier((ECKey) publicKey);
    }

    private ECPublicKey parsePublicKey(String pem) throws Exception {
        String sanitized = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replace("\\n", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(sanitized);
        return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(decoded));
    }

    private ECPrivateKey parsePrivateKey(String pem) throws Exception {
        String sanitized = pem
                .replace("-----BEGIN PRIVATE KEY-----", "")
                .replace("-----END PRIVATE KEY-----", "")
                .replace("\\n", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(sanitized);
        return (ECPrivateKey) KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(decoded));
    }
}
