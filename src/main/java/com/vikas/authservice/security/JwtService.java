package com.vikas.authservice.security;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.entity.Permission;
import com.vikas.authservice.entity.Role;
import com.vikas.authservice.entity.ServiceClient;
import com.vikas.authservice.entity.User;
import com.vikas.authservice.exception.AuthExceptions.InvalidTokenException;
import org.springframework.stereotype.Service;

import java.text.ParseException;
import java.time.Instant;
import java.util.*;

@Service
public class JwtService {

    public static final String TOKEN_TYPE_ACCESS = "access";
    public static final String TOKEN_TYPE_ID = "id";
    public static final String TOKEN_TYPE_MFA_CHALLENGE = "mfa_challenge";

    private final JwkKeyService jwkKeyService;
    private final AuthProperties authProperties;

    public JwtService(JwkKeyService jwkKeyService, AuthProperties authProperties) {
        this.jwkKeyService = jwkKeyService;
        this.authProperties = authProperties;
    }

    public record ParsedAccessToken(
            String jti,
            String issuer,
            String subject,
            String subjectType,
            String username,
            String email,
            String clientId,
            List<String> audiences,
            List<String> roles,
            List<String> permissions,
            List<String> scopes,
            long tokenVersion,
            Instant issuedAt,
            Instant expiresAt,
            Map<String, Object> actorClaim
    ) {}

    public record ParsedMfaChallenge(
            String jti,
            String subject,
            String clientId,
            String audience,
            Instant expiresAt
    ) {}

    public String generateUserAccessToken(User user, String clientId, Collection<String> requestedScopes, String audience) {
        return generateUserAccessToken(user, clientId, requestedScopes, audience, null);
    }

    public String generateUserAccessToken(
            User user,
            String clientId,
            Collection<String> requestedScopes,
            String audience,
            Map<String, Object> actorClaim
    ) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(authProperties.getJwt().getAccessTokenExpirationSeconds());

        List<String> roles = user.getRoles().stream()
                .map(Role::getName)
                .distinct()
                .sorted()
                .toList();

        List<String> permissions = user.getRoles().stream()
                .flatMap(r -> r.getPermissions().stream())
                .map(Permission::getName)
                .distinct()
                .sorted()
                .toList();

        Set<String> scopes = new LinkedHashSet<>();
        if (requestedScopes != null && !requestedScopes.isEmpty()) {
            scopes.addAll(requestedScopes);
        } else {
            scopes.add("openid");
            scopes.add("profile");
            scopes.add("email");
            scopes.addAll(permissions);
        }

        String targetAud = (audience != null && !audience.isBlank())
                ? audience
                : authProperties.getJwt().getDefaultAudience();

        JWTClaimsSet.Builder claimsBuilder = new JWTClaimsSet.Builder()
                .issuer(authProperties.getJwt().getIssuer())
                .subject(user.getPublicId())
                .audience(targetAud)
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .jwtID(UUID.randomUUID().toString())
                .claim("token_type", TOKEN_TYPE_ACCESS)
                .claim("subject_type", "user")
                .claim("username", user.getUsername())
                .claim("email", user.getEmail())
                .claim("email_verified", user.isEmailVerified())
                .claim("roles", roles)
                .claim("permissions", permissions)
                .claim("scope", String.join(" ", scopes))
                .claim("ver", user.getTokenVersion());

        if (clientId != null && !clientId.isBlank()) {
            claimsBuilder.claim("client_id", clientId);
        }
        if (actorClaim != null && !actorClaim.isEmpty()) {
            claimsBuilder.claim("act", actorClaim);
        }

        return signClaims(claimsBuilder.build(), new JOSEObjectType(authProperties.getJwt().getAccessTokenTyp()));
    }

    public String generateClientAccessToken(ServiceClient client, Collection<String> grantedScopes, String audience) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(authProperties.getJwt().getAccessTokenExpirationSeconds());

        String targetAud = (audience != null && !audience.isBlank())
                ? audience
                : authProperties.getJwt().getDefaultAudience();

        JWTClaimsSet claims = new JWTClaimsSet.Builder()
                .issuer(authProperties.getJwt().getIssuer())
                .subject("client:" + client.getClientId())
                .audience(targetAud)
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .jwtID(UUID.randomUUID().toString())
                .claim("token_type", TOKEN_TYPE_ACCESS)
                .claim("subject_type", "client")
                .claim("client_id", client.getClientId())
                .claim("roles", List.of("ROLE_SERVICE"))
                .claim("permissions", List.copyOf(grantedScopes))
                .claim("scope", String.join(" ", grantedScopes))
                .claim("ver", 0L)
                .build();

        return signClaims(claims, new JOSEObjectType(authProperties.getJwt().getAccessTokenTyp()));
    }

    public String generateDelegatedTokenFromParsed(
            ParsedAccessToken original,
            String callingClientId,
            Collection<String> downscopedScopes,
            String targetAudience
    ) {
        Instant now = Instant.now();
        Instant maxExp = now.plusSeconds(authProperties.getJwt().getAccessTokenExpirationSeconds());
        Instant exp = original.expiresAt().isBefore(maxExp) ? original.expiresAt() : maxExp;

        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .issuer(authProperties.getJwt().getIssuer())
                .subject(original.subject())
                .audience(targetAudience)
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .jwtID(UUID.randomUUID().toString())
                .claim("token_type", TOKEN_TYPE_ACCESS)
                .claim("subject_type", original.subjectType())
                .claim("roles", original.roles())
                .claim("permissions", original.permissions())
                .claim("scope", String.join(" ", downscopedScopes))
                .claim("ver", original.tokenVersion())
                .claim("client_id", callingClientId)
                .claim("act", Map.of("sub", "client:" + callingClientId));

        if (original.username() != null) builder.claim("username", original.username());
        if (original.email() != null) builder.claim("email", original.email());

        return signClaims(builder.build(), new JOSEObjectType(authProperties.getJwt().getAccessTokenTyp()));
    }

    public String generateIdToken(User user, String clientId, String nonce) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(authProperties.getJwt().getAccessTokenExpirationSeconds());

        List<String> roles = user.getRoles().stream().map(Role::getName).sorted().toList();

        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .issuer(authProperties.getJwt().getIssuer())
                .subject(user.getPublicId())
                .audience(clientId)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .jwtID(UUID.randomUUID().toString())
                .claim("token_type", TOKEN_TYPE_ID)
                .claim("preferred_username", user.getUsername())
                .claim("email", user.getEmail())
                .claim("email_verified", user.isEmailVerified())
                .claim("name", user.getFullName() != null ? user.getFullName() : user.getUsername())
                .claim("roles", roles);

        if (nonce != null && !nonce.isBlank()) {
            builder.claim("nonce", nonce);
        }

        return signClaims(builder.build(), JOSEObjectType.JWT);
    }

    public String generateMfaChallengeToken(User user, String clientId, String audience) {
        Instant now = Instant.now();
        Instant exp = now.plusSeconds(authProperties.getJwt().getMfaChallengeExpirationSeconds());

        JWTClaimsSet.Builder builder = new JWTClaimsSet.Builder()
                .issuer(authProperties.getJwt().getIssuer())
                .subject(user.getPublicId())
                .audience("mfa-verification")
                .issueTime(Date.from(now))
                .notBeforeTime(Date.from(now))
                .expirationTime(Date.from(exp))
                .jwtID(UUID.randomUUID().toString())
                .claim("token_type", TOKEN_TYPE_MFA_CHALLENGE)
                .claim("scope", "mfa:verify");

        if (clientId != null && !clientId.isBlank()) {
            builder.claim("client_id", clientId);
        }
        if (audience != null && !audience.isBlank()) {
            builder.claim("target_aud", audience);
        }

        return signClaims(builder.build(), new JOSEObjectType("mfa+jwt"));
    }

    public ParsedMfaChallenge parseAndValidateMfaChallenge(String token) {
        JWTClaimsSet claims = parseAndVerifyClaims(token, "mfa+jwt", TOKEN_TYPE_MFA_CHALLENGE);
        try {
            return new ParsedMfaChallenge(
                    claims.getJWTID(),
                    claims.getSubject(),
                    claims.getStringClaim("client_id"),
                    claims.getStringClaim("target_aud"),
                    claims.getExpirationTime().toInstant()
            );
        } catch (ParseException e) {
            throw new InvalidTokenException("Malformed MFA challenge token");
        }
    }

    public ParsedAccessToken parseAndValidateAccessToken(String token) {
        JWTClaimsSet claims = parseAndVerifyClaims(
                token,
                authProperties.getJwt().getAccessTokenTyp(),
                TOKEN_TYPE_ACCESS
        );
        try {
            List<String> roles = safeStringList(claims.getClaim("roles"));
            List<String> permissions = safeStringList(claims.getClaim("permissions"));
            List<String> audiences = claims.getAudience() != null ? claims.getAudience() : List.of();
            String scopeStr = claims.getStringClaim("scope");
            List<String> scopes = (scopeStr == null || scopeStr.isBlank())
                    ? List.of()
                    : Arrays.stream(scopeStr.split("\\s+")).filter(s -> !s.isBlank()).toList();
            long ver = claims.getLongClaim("ver") != null ? claims.getLongClaim("ver") : 0L;

            @SuppressWarnings("unchecked")
            Map<String, Object> act = claims.getClaim("act") instanceof Map<?, ?> m
                    ? (Map<String, Object>) m
                    : null;

            return new ParsedAccessToken(
                    claims.getJWTID(),
                    claims.getIssuer(),
                    claims.getSubject(),
                    Optional.ofNullable(claims.getStringClaim("subject_type")).orElse("user"),
                    claims.getStringClaim("username"),
                    claims.getStringClaim("email"),
                    claims.getStringClaim("client_id"),
                    audiences,
                    roles,
                    permissions,
                    scopes,
                    ver,
                    claims.getIssueTime() != null ? claims.getIssueTime().toInstant() : Instant.now(),
                    claims.getExpirationTime().toInstant(),
                    act
            );
        } catch (ParseException e) {
            throw new InvalidTokenException("Malformed access token claims");
        }
    }

    private JWTClaimsSet parseAndVerifyClaims(String token, String expectedTyp, String expectedTokenTypeClaim) {
        if (token == null || token.isBlank()) {
            throw new InvalidTokenException("Missing token");
        }
        try {
            SignedJWT signedJWT = SignedJWT.parse(token);
            JWSHeader header = signedJWT.getHeader();

            JWSAlgorithm alg = header.getAlgorithm();
            if (alg == null || !alg.equals(jwkKeyService.getJwsAlgorithm())) {
                throw new InvalidTokenException("Invalid or disallowed JWT signing algorithm");
            }

            JOSEObjectType typ = header.getType();
            if (typ == null || !expectedTyp.equalsIgnoreCase(typ.getType())) {
                throw new InvalidTokenException("Invalid JWT token type header");
            }

            String kid = header.getKeyID();
            JWK verificationKey = jwkKeyService.getVerificationKey(kid)
                    .orElseThrow(() -> new InvalidTokenException("Unknown signing key identifier"));

            if (!signedJWT.verify(jwkKeyService.createVerifier(verificationKey))) {
                throw new InvalidTokenException("Invalid JWT signature");
            }

            JWTClaimsSet claims = signedJWT.getJWTClaimsSet();

            String expectedIssuer = authProperties.getJwt().getIssuer();
            if (!expectedIssuer.equals(claims.getIssuer())) {
                throw new InvalidTokenException("Invalid token issuer");
            }

            String tokenType = claims.getStringClaim("token_type");
            if (!expectedTokenTypeClaim.equals(tokenType)) {
                throw new InvalidTokenException("Token is not an access token");
            }

            Instant now = Instant.now();
            long skew = authProperties.getJwt().getClockSkewSeconds();
            Date exp = claims.getExpirationTime();
            if (exp == null || exp.toInstant().plusSeconds(skew).isBefore(now)) {
                throw new InvalidTokenException("Token has expired");
            }
            Date nbf = claims.getNotBeforeTime();
            if (nbf != null && nbf.toInstant().minusSeconds(skew).isAfter(now)) {
                throw new InvalidTokenException("Token is not yet valid");
            }

            if (claims.getJWTID() == null || claims.getJWTID().isBlank()) {
                throw new InvalidTokenException("Missing token jti");
            }
            if (claims.getSubject() == null || claims.getSubject().isBlank()) {
                throw new InvalidTokenException("Missing token subject");
            }
            return claims;
        } catch (InvalidTokenException e) {
            throw e;
        } catch (ParseException | JOSEException e) {
            throw new InvalidTokenException("Malformed or unverifiable JWT");
        }
    }

    private String signClaims(JWTClaimsSet claims, JOSEObjectType typ) {
        try {
            JWK signingKey = jwkKeyService.getActiveSigningKey();
            JWSHeader header = new JWSHeader.Builder(jwkKeyService.getJwsAlgorithm())
                    .keyID(signingKey.getKeyID())
                    .type(typ)
                    .build();
            SignedJWT signedJWT = new SignedJWT(header, claims);
            signedJWT.sign(jwkKeyService.createSigner(signingKey));
            return signedJWT.serialize();
        } catch (JOSEException e) {
            throw new IllegalStateException("Failed to sign JWT", e);
        }
    }

    private List<String> safeStringList(Object raw) {
        if (!(raw instanceof Collection<?> col)) {
            return List.of();
        }
        return col.stream()
                .filter(Objects::nonNull)
                .map(Object::toString)
                .filter(s -> !s.isBlank())
                .toList();
    }
}
