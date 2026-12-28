package com.vikas.authservice.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnExpression("!T(org.springframework.util.StringUtils).hasText('${spring.mail.host:}')")
public class LoggingNotificationService implements NotificationService {

    private static final Logger log = LoggerFactory.getLogger(LoggingNotificationService.class);

    @Override
    @Async("notificationExecutor")
    public void sendEmailVerification(String email, String username, String verificationToken) {
        // Fallback when spring.mail.host is not configured; never logs sensitive raw tokens.
        log.info("[NOTIFICATION] Email verification dispatched for username={} email={}", username, email);
    }

    @Override
    @Async("notificationExecutor")
    public void sendPasswordReset(String email, String username, String resetToken) {
        log.info("[NOTIFICATION] Password reset dispatched for username={} email={}", username, email);
    }
}
