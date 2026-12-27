package com.vikas.authservice.config;

import com.zaxxer.hikari.HikariDataSource;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.jdbc.DataSourceBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.env.Environment;
import org.springframework.core.env.Profiles;

import javax.sql.DataSource;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Properties;

/**
 * Selects the runtime database connection: tries PostgreSQL first (parsing DATABASE_URL
 * or DB_URL) and falls back to an in-memory H2 database in PostgreSQL mode when local
 * setup has no database running. Fallback is disabled under the prod profile.
 */
@Configuration
public class SmartDataSourceConfig {

    private static final Logger log = LoggerFactory.getLogger(SmartDataSourceConfig.class);

    public enum ActiveDatabaseEngine {
        POSTGRESQL,
        H2_FALLBACK,
        H2_EXPLICIT
    }

    public record ResolvedPostgresTarget(String jdbcUrl, String username, String password, String databaseName) {}

    private volatile ActiveDatabaseEngine activeEngine = ActiveDatabaseEngine.H2_EXPLICIT;

    @Bean
    @Primary
    public DataSource dataSource(AuthProperties authProperties, Environment environment) {
        AuthProperties.Datasource dsProps = authProperties.getDatasource();
        boolean isProd = environment.acceptsProfiles(Profiles.of("prod"));
        String mode = dsProps.getMode() != null ? dsProps.getMode().trim().toLowerCase() : "auto";

        if ("h2".equals(mode)) {
            this.activeEngine = ActiveDatabaseEngine.H2_EXPLICIT;
            log.info("[DATABASE] Explicit H2 mode active (MODE=PostgreSQL)");
            return buildH2DataSource(dsProps.getH2());
        }

        ResolvedPostgresTarget target = resolvePostgresTarget(dsProps);
        StringBuilder failureReason = new StringBuilder();
        if (tryConnectOrInitializePostgres(target, dsProps.getPostgres().getConnectTimeoutSeconds(),
                dsProps.isAutoCreateDb() && !isProd, failureReason)) {
            this.activeEngine = ActiveDatabaseEngine.POSTGRESQL;
            log.info("[DATABASE] Connected to PostgreSQL at {} (user={})", target.jdbcUrl(), target.username());
            return buildPostgresDataSource(target, dsProps.getPostgres());
        }

        if (isProd || !dsProps.isFallbackToH2() || "postgres".equals(mode)) {
            throw new IllegalStateException(
                    "Unable to connect to PostgreSQL at " + target.jdbcUrl()
                            + " (" + failureReason + ") and H2 fallback is disabled.");
        }

        this.activeEngine = ActiveDatabaseEngine.H2_FALLBACK;
        log.warn("[DATABASE] PostgreSQL unavailable at {} ({}). Falling back seamlessly to embedded H2 (MODE=PostgreSQL) so the application runs zero-config.",
                target.jdbcUrl(), failureReason);
        return buildH2DataSource(dsProps.getH2());
    }

    public ActiveDatabaseEngine getActiveEngine() {
        return activeEngine;
    }

    public ResolvedPostgresTarget resolvePostgresTarget(AuthProperties.Datasource dsProps) {
        String rawUri = dsProps.getDatabaseUrl();
        if (rawUri != null && !rawUri.isBlank()) {
            return parseDatabaseUri(rawUri.trim(), dsProps.getPostgres());
        }
        AuthProperties.Datasource.Postgres pg = dsProps.getPostgres();
        return new ResolvedPostgresTarget(pg.getUrl(), pg.getUsername(), pg.getPassword(), pg.getDatabaseName());
    }

    static ResolvedPostgresTarget parseDatabaseUri(String rawUri, AuthProperties.Datasource.Postgres defaults) {
        if (rawUri.startsWith("jdbc:")) {
            return new ResolvedPostgresTarget(rawUri, defaults.getUsername(), defaults.getPassword(), defaults.getDatabaseName());
        }
        URI uri = URI.create(rawUri);
        String scheme = uri.getScheme();
        if (scheme == null || (!"postgres".equalsIgnoreCase(scheme) && !"postgresql".equalsIgnoreCase(scheme))) {
            throw new IllegalArgumentException("Unsupported DATABASE_URL scheme: " + scheme);
        }
        String username = defaults.getUsername();
        String password = defaults.getPassword();
        if (uri.getRawUserInfo() != null && !uri.getRawUserInfo().isBlank()) {
            String[] userInfo = uri.getRawUserInfo().split(":", 2);
            username = URLDecoder.decode(userInfo[0], StandardCharsets.UTF_8);
            if (userInfo.length > 1) {
                password = URLDecoder.decode(userInfo[1], StandardCharsets.UTF_8);
            }
        }
        int port = uri.getPort() > 0 ? uri.getPort() : 5432;
        String path = uri.getPath() != null && uri.getPath().startsWith("/")
                ? uri.getPath().substring(1)
                : defaults.getDatabaseName();
        String dbName = path.isBlank() ? defaults.getDatabaseName() : path;
        String query = (uri.getRawQuery() != null && !uri.getRawQuery().isBlank()) ? "?" + uri.getRawQuery() : "";
        String jdbcUrl = "jdbc:postgresql://" + uri.getHost() + ":" + port + "/" + dbName + query;
        return new ResolvedPostgresTarget(jdbcUrl, username, password, dbName);
    }

    boolean tryConnectOrInitializePostgres(
            ResolvedPostgresTarget target,
            int connectTimeoutSeconds,
            boolean allowAutoCreateDb,
            StringBuilder failureReason
    ) {
        Properties props = new Properties();
        props.setProperty("user", target.username());
        props.setProperty("password", target.password());
        props.setProperty("connectTimeout", String.valueOf(Math.max(1, connectTimeoutSeconds)));

        try (Connection conn = DriverManager.getConnection(target.jdbcUrl(), props)) {
            return conn.isValid(Math.max(2, connectTimeoutSeconds));
        } catch (SQLException ex) {
            if (allowAutoCreateDb && "3D000".equals(ex.getSQLState())) {
                return createPostgresDatabaseIfMissing(target, props, failureReason);
            }
            failureReason.append("sqlState=").append(ex.getSQLState()).append(": ").append(ex.getMessage());
            return false;
        }
    }

    private boolean createPostgresDatabaseIfMissing(
            ResolvedPostgresTarget target,
            Properties props,
            StringBuilder failureReason
    ) {
        String dbName = target.databaseName();
        if (dbName == null || !dbName.matches("^[a-zA-Z0-9_]+$")) {
            failureReason.append("unsafe database name: ").append(dbName);
            return false;
        }
        int qIdx = target.jdbcUrl().indexOf('?');
        String baseUrl = qIdx >= 0 ? target.jdbcUrl().substring(0, qIdx) : target.jdbcUrl();
        String querySuffix = qIdx >= 0 ? target.jdbcUrl().substring(qIdx) : "";
        int lastSlash = baseUrl.lastIndexOf('/');
        if (lastSlash < 0) {
            failureReason.append("invalid jdbc url");
            return false;
        }
        String adminUrl = baseUrl.substring(0, lastSlash + 1) + "postgres" + querySuffix;
        try (Connection adminConn = DriverManager.getConnection(adminUrl, props);
             Statement stmt = adminConn.createStatement()) {
            stmt.execute("CREATE DATABASE " + dbName);
            log.info("[DATABASE] Created PostgreSQL database '{}'", dbName);
        } catch (SQLException createEx) {
            failureReason.append("auto-create failed sqlState=").append(createEx.getSQLState())
                    .append(": ").append(createEx.getMessage());
            return false;
        }

        try (Connection verifyConn = DriverManager.getConnection(target.jdbcUrl(), props)) {
            return verifyConn.isValid(2);
        } catch (SQLException verifyEx) {
            failureReason.append("post-create connect failed: ").append(verifyEx.getMessage());
            return false;
        }
    }

    private DataSource buildPostgresDataSource(
            ResolvedPostgresTarget target,
            AuthProperties.Datasource.Postgres pgConfig
    ) {
        HikariDataSource ds = DataSourceBuilder.create()
                .type(HikariDataSource.class)
                .driverClassName("org.postgresql.Driver")
                .url(target.jdbcUrl())
                .username(target.username())
                .password(target.password())
                .build();
        ds.setPoolName("AuthPostgresPool");
        ds.setMaximumPoolSize(Math.max(2, pgConfig.getMaxPoolSize()));
        ds.setMinimumIdle(Math.max(0, pgConfig.getMinIdle()));
        ds.setIdleTimeout(120_000L);
        ds.setMaxLifetime(240_000L);
        return ds;
    }

    private DataSource buildH2DataSource(AuthProperties.Datasource.H2 h2) {
        HikariDataSource ds = DataSourceBuilder.create()
                .type(HikariDataSource.class)
                .driverClassName("org.h2.Driver")
                .url(h2.getUrl())
                .username(h2.getUsername())
                .password(h2.getPassword())
                .build();
        ds.setPoolName("AuthH2FallbackPool");
        ds.setMaximumPoolSize(10);
        return ds;
    }
}
