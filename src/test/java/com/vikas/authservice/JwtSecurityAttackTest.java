package com.vikas.authservice;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.entity.Permission;
import com.vikas.authservice.entity.Role;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.InvalidTokenException;
import com.vikas.authservice.security.JwkKeyService;
import com.vikas.authservice.security.JwtService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@SpringBootTest
class JwtSecurityAttackTest {

    @Autowired
    private JwtService jwtService;

    @Autowired
    private JwkKeyService jwkKeyService;

    @Autowired
    private AuthProperties authProperties;

    private User sampleUser() {
        Role role = new Role("ROLE_USER", "User", Set.of(new Permission("profile:read", "Read profile")));
        User user = new User("alice", "alice@example.com", "hashed", "Alice", Set.of(role));
        user.setEmailVerified(true);
        return user;
    }

    @Test
    void validAccessTokenVerifiesViaPublicJwks() throws Exception {
        User user = sampleUser();
        String token = jwtService.generateUserAccessToken(user, null, null, null);

        SignedJWT signed = SignedJWT.parse(token);
        assertThat(signed.getHeader().getType().getType()).isEqualTo(authProperties.getJwt().getAccessTokenTyp());
        assertThat(signed.getHeader().getAlgorithm()).isEqualTo(jwkKeyService.getJwsAlgorithm());

        JWKSet jwkSet = JWKSet.parse(jwkKeyService.getPublicJwkSetJson());
        RSAKey publicKey = (RSAKey) jwkSet.getKeyByKeyId(signed.getHeader().getKeyID());
        assertThat(publicKey).isNotNull();
        assertThat(publicKey.isPrivate()).isFalse();
        assertThat(signed.verify(new RSASSAVerifier(publicKey.toRSAPublicKey()))).isTrue();

        var parsed = jwtService.parseAndValidateAccessToken(token);
        assertThat(parsed.subject()).isEqualTo(user.getPublicId());
        assertThat(parsed.username()).isEqualTo("alice");
        assertThat(parsed.roles()).containsExactly("ROLE_USER");
        assertThat(parsed.permissions()).containsExactly("profile:read");
    }

    @Test
    void rejectsAlgorithmNoneToken() {
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(authProperties.getJwt().getIssuer())
                .subject("fake-user")
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .jwtID(UUID.randomUUID().toString())
                .claim("token_type", "access")
                .build();
        PlainJWT unsigned = new PlainJWT(claims);

        assertThatThrownBy(() -> jwtService.parseAndValidateAccessToken(unsigned.serialize()))
                .isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void rejectsAlgorithmConfusionHs256SignedWithPublicKey() throws Exception {
        byte[] publicKeyBytes = ((RSAKey) jwkKeyService.getActiveSigningKey()).toRSAPublicKey().getEncoded();
        byte[] secretBytes = Arrays.copyOf(publicKeyBytes, Math.max(32, publicKeyBytes.length));
        if (secretBytes.length < 32) {
            secretBytes = Base64.getEncoder().encodeToString(publicKeyBytes).getBytes(StandardCharsets.UTF_8);
        }

        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.HS256)
                .keyID(jwkKeyService.getActiveSigningKey().getKeyID())
                .type(new JOSEObjectType(authProperties.getJwt().getAccessTokenTyp()))
                .build();
        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(authProperties.getJwt().getIssuer())
                .subject("forged-admin")
                .expirationTime(Date.from(Instant.now().plusSeconds(300)))
                .jwtID(UUID.randomUUID().toString())
                .claim("token_type", "access")
                .claim("roles", List.of("ROLE_ADMIN"))
                .build();

        SignedJWT forged = new SignedJWT(header, claims);
        forged.sign(new MACSigner(secretBytes));

        assertThatThrownBy(() -> jwtService.parseAndValidateAccessToken(forged.serialize()))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("algorithm");
    }

    @Test
    void rejectsIdTokenSubstitutedAsAccessToken() {
        User user = sampleUser();
        String idToken = jwtService.generateIdToken(user, "demo-spa", "nonce-123");

        assertThatThrownBy(() -> jwtService.parseAndValidateAccessToken(idToken))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("not an access token");
    }

    @Test
    void rejectsTokenWithUnknownKeyId() throws Exception {
        User user = sampleUser();
        String valid = jwtService.generateUserAccessToken(user, null, null, null);
        SignedJWT parsed = SignedJWT.parse(valid);

        JWSHeader tamperedHeader = new JWSHeader.Builder(jwkKeyService.getJwsAlgorithm())
                .keyID("unknown-kid-999")
                .type(new JOSEObjectType(authProperties.getJwt().getAccessTokenTyp()))
                .build();
        SignedJWT tampered = new SignedJWT(tamperedHeader, parsed.getJWTClaimsSet());
        tampered.sign(jwkKeyService.createSigner(jwkKeyService.getActiveSigningKey()));

        assertThatThrownBy(() -> jwtService.parseAndValidateAccessToken(tampered.serialize()))
                .isInstanceOf(InvalidTokenException.class)
                .hasMessageContaining("Unknown signing key");
    }

    @Test
    void keyRotationKeepsRetiredPublicKeysValidDuringRollover() {
        User user = sampleUser();
        String tokenBeforeRotation = jwtService.generateUserAccessToken(user, null, null, null);

        JWK newKey = jwkKeyService.rotateKey();
        String tokenAfterRotation = jwtService.generateUserAccessToken(user, null, null, null);

        assertThat(jwtService.parseAndValidateAccessToken(tokenBeforeRotation).username()).isEqualTo("alice");
        assertThat(jwtService.parseAndValidateAccessToken(tokenAfterRotation).username()).isEqualTo("alice");
        assertThat(jwkKeyService.getActiveKeyIds()).contains(newKey.getKeyID());
    }
}
