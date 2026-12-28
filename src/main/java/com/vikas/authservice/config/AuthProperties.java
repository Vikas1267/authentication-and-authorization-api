package com.vikas.authservice.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

@ConfigurationProperties(prefix = "app")
public class AuthProperties {

    private Datasource datasource = new Datasource();
    private Jwt jwt = new Jwt();
    private Security security = new Security();
    private Cookies cookies = new Cookies();
    private Cors cors = new Cors();
    private RateLimit rateLimit = new RateLimit();
    private Seed seed = new Seed();
    private BootstrapAdmin bootstrapAdmin = new BootstrapAdmin();

    public Datasource getDatasource() { return datasource; }
    public void setDatasource(Datasource datasource) { this.datasource = datasource; }

    public Jwt getJwt() { return jwt; }
    public void setJwt(Jwt jwt) { this.jwt = jwt; }

    public Security getSecurity() { return security; }
    public void setSecurity(Security security) { this.security = security; }

    public Cookies getCookies() { return cookies; }
    public void setCookies(Cookies cookies) { this.cookies = cookies; }

    public Cors getCors() { return cors; }
    public void setCors(Cors cors) { this.cors = cors; }

    public RateLimit getRateLimit() { return rateLimit; }
    public void setRateLimit(RateLimit rateLimit) { this.rateLimit = rateLimit; }

    public Seed getSeed() { return seed; }
    public void setSeed(Seed seed) { this.seed = seed; }

    public BootstrapAdmin getBootstrapAdmin() { return bootstrapAdmin; }
    public void setBootstrapAdmin(BootstrapAdmin bootstrapAdmin) { this.bootstrapAdmin = bootstrapAdmin; }

    public static class Datasource {
        private String mode = "auto";
        private boolean fallbackToH2 = true;
        private boolean autoCreateDb = true;
        private String databaseUrl = "";
        private Postgres postgres = new Postgres();
        private H2 h2 = new H2();

        public String getMode() { return mode; }
        public void setMode(String mode) { this.mode = mode; }
        public boolean isFallbackToH2() { return fallbackToH2; }
        public void setFallbackToH2(boolean fallbackToH2) { this.fallbackToH2 = fallbackToH2; }
        public boolean isAutoCreateDb() { return autoCreateDb; }
        public void setAutoCreateDb(boolean autoCreateDb) { this.autoCreateDb = autoCreateDb; }
        public String getDatabaseUrl() { return databaseUrl; }
        public void setDatabaseUrl(String databaseUrl) { this.databaseUrl = databaseUrl; }
        public Postgres getPostgres() { return postgres; }
        public void setPostgres(Postgres postgres) { this.postgres = postgres; }
        public H2 getH2() { return h2; }
        public void setH2(H2 h2) { this.h2 = h2; }

        public static class Postgres {
            private String url = "jdbc:postgresql://localhost:5432/authdb";
            private String username = "root";
            private String password = "root";
            private String databaseName = "authdb";
            private int connectTimeoutSeconds = 2;
            private int maxPoolSize = 10;
            private int minIdle = 1;

            public String getUrl() { return url; }
            public void setUrl(String url) { this.url = url; }
            public String getUsername() { return username; }
            public void setUsername(String username) { this.username = username; }
            public String getPassword() { return password; }
            public void setPassword(String password) { this.password = password; }
            public String getDatabaseName() { return databaseName; }
            public void setDatabaseName(String databaseName) { this.databaseName = databaseName; }
            public int getConnectTimeoutSeconds() { return connectTimeoutSeconds; }
            public void setConnectTimeoutSeconds(int connectTimeoutSeconds) { this.connectTimeoutSeconds = connectTimeoutSeconds; }
            public int getMaxPoolSize() { return maxPoolSize; }
            public void setMaxPoolSize(int maxPoolSize) { this.maxPoolSize = maxPoolSize; }
            public int getMinIdle() { return minIdle; }
            public void setMinIdle(int minIdle) { this.minIdle = minIdle; }
        }

        public static class H2 {
            private String url = "jdbc:h2:mem:authdb;MODE=PostgreSQL;DB_CLOSE_DELAY=-1;DB_CLOSE_ON_EXIT=FALSE";
            private String username = "sa";
            private String password = "";

            public String getUrl() { return url; }
            public void setUrl(String url) { this.url = url; }
            public String getUsername() { return username; }
            public void setUsername(String username) { this.username = username; }
            public String getPassword() { return password; }
            public void setPassword(String password) { this.password = password; }
        }
    }

    public static class Jwt {
        private String issuer = "http://localhost:8080";
        private String defaultAudience = "auth-api-clients";
        private String algorithm = "RS256";
        private String accessTokenTyp = "JWT";
        private long accessTokenExpirationSeconds = 900;
        private long refreshTokenExpirationSeconds = 604800;
        private long authCodeExpirationSeconds = 120;
        private long mfaChallengeExpirationSeconds = 300;
        private long clockSkewSeconds = 30;
        private String privateKeyPem = "";
        private String publicKeyPem = "";
        private String keyId = "";

        public String getIssuer() { return issuer; }
        public void setIssuer(String issuer) { this.issuer = issuer; }
        public String getDefaultAudience() { return defaultAudience; }
        public void setDefaultAudience(String defaultAudience) { this.defaultAudience = defaultAudience; }
        public String getAlgorithm() { return algorithm; }
        public void setAlgorithm(String algorithm) { this.algorithm = algorithm; }
        public String getAccessTokenTyp() { return accessTokenTyp; }
        public void setAccessTokenTyp(String accessTokenTyp) { this.accessTokenTyp = accessTokenTyp; }
        public long getAccessTokenExpirationSeconds() { return accessTokenExpirationSeconds; }
        public void setAccessTokenExpirationSeconds(long accessTokenExpirationSeconds) { this.accessTokenExpirationSeconds = accessTokenExpirationSeconds; }
        public long getRefreshTokenExpirationSeconds() { return refreshTokenExpirationSeconds; }
        public void setRefreshTokenExpirationSeconds(long refreshTokenExpirationSeconds) { this.refreshTokenExpirationSeconds = refreshTokenExpirationSeconds; }
        public long getAuthCodeExpirationSeconds() { return authCodeExpirationSeconds; }
        public void setAuthCodeExpirationSeconds(long authCodeExpirationSeconds) { this.authCodeExpirationSeconds = authCodeExpirationSeconds; }
        public long getMfaChallengeExpirationSeconds() { return mfaChallengeExpirationSeconds; }
        public void setMfaChallengeExpirationSeconds(long mfaChallengeExpirationSeconds) { this.mfaChallengeExpirationSeconds = mfaChallengeExpirationSeconds; }
        public long getClockSkewSeconds() { return clockSkewSeconds; }
        public void setClockSkewSeconds(long clockSkewSeconds) { this.clockSkewSeconds = clockSkewSeconds; }
        public String getPrivateKeyPem() { return privateKeyPem; }
        public void setPrivateKeyPem(String privateKeyPem) { this.privateKeyPem = privateKeyPem; }
        public String getPublicKeyPem() { return publicKeyPem; }
        public void setPublicKeyPem(String publicKeyPem) { this.publicKeyPem = publicKeyPem; }
        public String getKeyId() { return keyId; }
        public void setKeyId(String keyId) { this.keyId = keyId; }
    }

    public static class Security {
        private int maxFailedAttempts = 5;
        private long lockDurationMinutes = 15;
        private boolean requireEmailVerification = false;
        private int bcryptStrength = 12;
        private boolean gatewayRequireClientAuth = true;
        private long verificationTokenExpirationMinutes = 30;
        private long passwordResetTokenExpirationMinutes = 15;
        private int maxActiveSessionsPerUser = 10;
        private int auditRetentionDays = 90;
        private String mfaEncryptionKey = "";

        public int getMaxFailedAttempts() { return maxFailedAttempts; }
        public void setMaxFailedAttempts(int maxFailedAttempts) { this.maxFailedAttempts = maxFailedAttempts; }
        public long getLockDurationMinutes() { return lockDurationMinutes; }
        public void setLockDurationMinutes(long lockDurationMinutes) { this.lockDurationMinutes = lockDurationMinutes; }
        public boolean isRequireEmailVerification() { return requireEmailVerification; }
        public void setRequireEmailVerification(boolean requireEmailVerification) { this.requireEmailVerification = requireEmailVerification; }
        public int getBcryptStrength() { return bcryptStrength; }
        public void setBcryptStrength(int bcryptStrength) { this.bcryptStrength = bcryptStrength; }
        public boolean isGatewayRequireClientAuth() { return gatewayRequireClientAuth; }
        public void setGatewayRequireClientAuth(boolean gatewayRequireClientAuth) { this.gatewayRequireClientAuth = gatewayRequireClientAuth; }
        public long getVerificationTokenExpirationMinutes() { return verificationTokenExpirationMinutes; }
        public void setVerificationTokenExpirationMinutes(long verificationTokenExpirationMinutes) { this.verificationTokenExpirationMinutes = verificationTokenExpirationMinutes; }
        public long getPasswordResetTokenExpirationMinutes() { return passwordResetTokenExpirationMinutes; }
        public void setPasswordResetTokenExpirationMinutes(long passwordResetTokenExpirationMinutes) { this.passwordResetTokenExpirationMinutes = passwordResetTokenExpirationMinutes; }
        public int getMaxActiveSessionsPerUser() { return maxActiveSessionsPerUser; }
        public void setMaxActiveSessionsPerUser(int maxActiveSessionsPerUser) { this.maxActiveSessionsPerUser = maxActiveSessionsPerUser; }
        public int getAuditRetentionDays() { return auditRetentionDays; }
        public void setAuditRetentionDays(int auditRetentionDays) { this.auditRetentionDays = auditRetentionDays; }
        public String getMfaEncryptionKey() { return mfaEncryptionKey; }
        public void setMfaEncryptionKey(String mfaEncryptionKey) { this.mfaEncryptionKey = mfaEncryptionKey; }
    }

    public static class Cookies {
        private boolean enabled = true;
        private String refreshCookieName = "refresh_token";
        private boolean secure = false;
        private String sameSite = "Lax";

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getRefreshCookieName() { return refreshCookieName; }
        public void setRefreshCookieName(String refreshCookieName) { this.refreshCookieName = refreshCookieName; }
        public boolean isSecure() { return secure; }
        public void setSecure(boolean secure) { this.secure = secure; }
        public String getSameSite() { return sameSite; }
        public void setSameSite(String sameSite) { this.sameSite = sameSite; }
    }

    public static class Cors {
        private List<String> allowedOrigins = new ArrayList<>();
        private List<String> allowedMethods = new ArrayList<>();
        private List<String> allowedHeaders = new ArrayList<>();
        private List<String> exposedHeaders = new ArrayList<>();
        private boolean allowCredentials = true;
        private long maxAge = 3600;

        public List<String> getAllowedOrigins() { return allowedOrigins; }
        public void setAllowedOrigins(List<String> allowedOrigins) { this.allowedOrigins = allowedOrigins; }
        public List<String> getAllowedMethods() { return allowedMethods; }
        public void setAllowedMethods(List<String> allowedMethods) { this.allowedMethods = allowedMethods; }
        public List<String> getAllowedHeaders() { return allowedHeaders; }
        public void setAllowedHeaders(List<String> allowedHeaders) { this.allowedHeaders = allowedHeaders; }
        public List<String> getExposedHeaders() { return exposedHeaders; }
        public void setExposedHeaders(List<String> exposedHeaders) { this.exposedHeaders = exposedHeaders; }
        public boolean isAllowCredentials() { return allowCredentials; }
        public void setAllowCredentials(boolean allowCredentials) { this.allowCredentials = allowCredentials; }
        public long getMaxAge() { return maxAge; }
        public void setMaxAge(long maxAge) { this.maxAge = maxAge; }
    }

    public static class RateLimit {
        private boolean enabled = true;
        private int authRequestsPerMinute = 30;
        private int maxBucketsInMemory = 50000;
        private boolean trustForwardedHeaders = false;

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public int getAuthRequestsPerMinute() { return authRequestsPerMinute; }
        public void setAuthRequestsPerMinute(int authRequestsPerMinute) { this.authRequestsPerMinute = authRequestsPerMinute; }
        public int getMaxBucketsInMemory() { return maxBucketsInMemory; }
        public void setMaxBucketsInMemory(int maxBucketsInMemory) { this.maxBucketsInMemory = maxBucketsInMemory; }
        public boolean isTrustForwardedHeaders() { return trustForwardedHeaders; }
        public void setTrustForwardedHeaders(boolean trustForwardedHeaders) { this.trustForwardedHeaders = trustForwardedHeaders; }
    }

    public static class Seed {
        private boolean enabled = false;
        private String adminPassword = "";
        private String userPassword = "";
        private String gatewayClientSecret = "";
        private String backendClientSecret = "";

        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getAdminPassword() { return adminPassword; }
        public void setAdminPassword(String adminPassword) { this.adminPassword = adminPassword; }
        public String getUserPassword() { return userPassword; }
        public void setUserPassword(String userPassword) { this.userPassword = userPassword; }
        public String getGatewayClientSecret() { return gatewayClientSecret; }
        public void setGatewayClientSecret(String gatewayClientSecret) { this.gatewayClientSecret = gatewayClientSecret; }
        public String getBackendClientSecret() { return backendClientSecret; }
        public void setBackendClientSecret(String backendClientSecret) { this.backendClientSecret = backendClientSecret; }
    }

    public static class BootstrapAdmin {
        private String username = "";
        private String email = "";
        private String password = "";
        private String fullName = "Platform Administrator";

        public String getUsername() { return username; }
        public void setUsername(String username) { this.username = username; }
        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
        public String getFullName() { return fullName; }
        public void setFullName(String fullName) { this.fullName = fullName; }
    }
}
