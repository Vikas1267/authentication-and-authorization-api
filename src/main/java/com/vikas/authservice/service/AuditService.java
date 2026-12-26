package com.vikas.authservice.service;

import com.vikas.authservice.config.AuthProperties;
import com.vikas.authservice.entity.AuditLog;
import com.vikas.authservice.repository.AuditLogRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.time.temporal.ChronoUnit;

@Service
public class AuditService {

    private final AuditLogRepository auditLogRepository;
    private final AuthProperties authProperties;

    public AuditService(AuditLogRepository auditLogRepository, AuthProperties authProperties) {
        this.auditLogRepository = auditLogRepository;
        this.authProperties = authProperties;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void log(
            String eventType,
            String username,
            String userPublicId,
            String ipAddress,
            String userAgent,
            boolean success,
            String details
    ) {
        String safeUa = userAgent != null && userAgent.length() > 250
                ? userAgent.substring(0, 250)
                : userAgent;
        String safeDetails = details != null && details.length() > 495
                ? details.substring(0, 495)
                : details;
        auditLogRepository.save(new AuditLog(
                eventType,
                username,
                userPublicId,
                ipAddress,
                safeUa,
                success,
                safeDetails
        ));
    }

    @Scheduled(cron = "0 0 3 * * *")
    @Transactional
    public void purgeExpiredAuditLogs() {
        int days = Math.max(7, authProperties.getSecurity().getAuditRetentionDays());
        auditLogRepository.deleteOlderThan(Instant.now().minus(days, ChronoUnit.DAYS));
    }

    public static String extractClientIp(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        String remoteAddr = request.getRemoteAddr();
        return remoteAddr != null ? remoteAddr : "unknown";
    }

    public static String extractUserAgent(HttpServletRequest request) {
        if (request == null) {
            return "unknown";
        }
        String ua = request.getHeader("User-Agent");
        return ua != null && !ua.isBlank() ? ua : "unknown";
    }
}
