package com.vikas.authservice.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.JWSVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.vikas.authservice.config.AuthProperties;
import jakarta.annotation.PostConstruct;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

@Service
public class JwkKeyService {

    private static final Logger log = LoggerFactory.getLogger(JwkKeyService.class);
    private static final int MAX_RETAINED_KEYS = 3;

    private final AuthProperties authProperties;
    private final Environment environment;
    private final Map<String, SigningKeyStrategy> strategiesByAlgorithm = new HashMap<>();

    private volatile JWK activeSigningKey;
    private volatile JWSAlgorithm jwsAlgorithm;
    private volatile SigningKeyStrategy activeStrategy;
    private final Map<String, JWK> keysByKid = new ConcurrentHashMap<>();
    private final List<String> keyOrder = new CopyOnWriteArrayList<>();

    public JwkKeyService(
            AuthProperties authProperties,
            Environment environment,
            List<SigningKeyStrategy> strategies
    ) {
        this.authProperties = authProperties;
        this.environment = environment;
        for (SigningKeyStrategy strategy : strategies) {
            for (String alg : strategy.supportedAlgorithms()) {
                strategiesByAlgorithm.put(alg.toUpperCase(Locale.ROOT), strategy);
            }
        }
    }

    @PostConstruct
    public void init() {
        String algName = authProperties.getJwt().getAlgorithm() != null
                ? authProperties.getJwt().getAlgorithm().trim().toUpperCase(Locale.ROOT)
                : "RS256";

        SigningKeyStrategy strategy = strategiesByAlgorithm.get(algName);
        if (strategy == null) {
            throw new IllegalArgumentException(
                    "Unsupported asymmetric JWT algorithm: " + algName + ". Supported: " + strategiesByAlgorithm.keySet());
        }
        this.activeStrategy = strategy;
        this.jwsAlgorithm = JWSAlgorithm.parse(algName);

        String privatePem = authProperties.getJwt().getPrivateKeyPem();
        String publicPem = authProperties.getJwt().getPublicKeyPem();

        if (environment.acceptsProfiles(Profiles.of("prod"))
                && (privatePem == null || privatePem.isBlank() || publicPem == null || publicPem.isBlank())) {
            throw new IllegalStateException(
                    "Production profile requires JWT_PRIVATE_KEY_PEM and JWT_PUBLIC_KEY_PEM to be configured.");
        }

        if (privatePem != null && !privatePem.isBlank() && publicPem != null && !publicPem.isBlank()) {
            JWK configured = activeStrategy.loadFromPem(
                    jwsAlgorithm, privatePem, publicPem, authProperties.getJwt().getKeyId());
            registerNewActiveKey(configured);
            log.info("Loaded configured {} JWK signing key with kid={}", jwsAlgorithm.getName(), configured.getKeyID());
        } else {
            JWK ephemeral = activeStrategy.generateKey(jwsAlgorithm);
            registerNewActiveKey(ephemeral);
            log.warn("Generated ephemeral {} JWK signing key (kid={}). Configure JWT_PRIVATE_KEY_PEM / JWT_PUBLIC_KEY_PEM for persistence across restarts.",
                    jwsAlgorithm.getName(), ephemeral.getKeyID());
        }
    }

    public synchronized JWK rotateKey() {
        JWK newKey = activeStrategy.generateKey(jwsAlgorithm);
        registerNewActiveKey(newKey);
        log.info("Rotated {} signing key. New active kid={}. Total retained public keys={}",
                jwsAlgorithm.getName(), newKey.getKeyID(), keyOrder.size());
        return newKey;
    }

    public JWK getActiveSigningKey() {
        return activeSigningKey;
    }

    public JWSAlgorithm getJwsAlgorithm() {
        return jwsAlgorithm;
    }

    public Optional<JWK> getVerificationKey(String kid) {
        if (kid == null || kid.isBlank()) {
            return Optional.empty();
        }
        return Optional.ofNullable(keysByKid.get(kid));
    }

    public JWSSigner createSigner(JWK key) throws JOSEException {
        return activeStrategy.createSigner(key);
    }

    public JWSVerifier createVerifier(JWK key) throws JOSEException {
        return activeStrategy.createVerifier(key);
    }

    public Map<String, Object> getPublicJwkSetJson() {
        List<JWK> publicKeys = new ArrayList<>();
        for (int i = keyOrder.size() - 1; i >= 0; i--) {
            JWK key = keysByKid.get(keyOrder.get(i));
            if (key != null) {
                publicKeys.add(key.toPublicJWK());
            }
        }
        return new JWKSet(publicKeys).toJSONObject();
    }

    public List<String> getActiveKeyIds() {
        return List.copyOf(keyOrder);
    }

    private void registerNewActiveKey(JWK key) {
        this.activeSigningKey = key;
        this.keysByKid.put(key.getKeyID(), key);
        this.keyOrder.add(key.getKeyID());
        while (this.keyOrder.size() > MAX_RETAINED_KEYS) {
            String oldestKid = this.keyOrder.remove(0);
            if (!oldestKid.equals(this.activeSigningKey.getKeyID())) {
                this.keysByKid.remove(oldestKid);
            }
        }
    }
}
