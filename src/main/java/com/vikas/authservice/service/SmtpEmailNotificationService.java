package com.vikas.authservice.service;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.condition.ConditionalOnExpression;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

@Service
@ConditionalOnExpression("T(org.springframework.util.StringUtils).hasText('${spring.mail.host:}')")
public class SmtpEmailNotificationService implements NotificationService {

    private static final Logger log = LoggerFactory.getLogger(SmtpEmailNotificationService.class);

    private final JavaMailSender mailSender;
    private final String fromAddress;

    public SmtpEmailNotificationService(
            JavaMailSender mailSender,
            @Value("${spring.mail.username:no-reply@authservice.local}") String fromAddress
    ) {
        this.mailSender = mailSender;
        this.fromAddress = (fromAddress != null && !fromAddress.isBlank())
                ? fromAddress.trim()
                : "no-reply@authservice.local";
    }

    @Override
    @Async("notificationExecutor")
    public void sendEmailVerification(String email, String username, String verificationToken) {
        sendEmail(
                email,
                "Verify your account",
                "Hello " + username + ",\n\nUse this verification token to verify your email:\n"
                        + verificationToken + "\n\nThis token is single-use and expires shortly."
        );
    }

    @Override
    @Async("notificationExecutor")
    public void sendPasswordReset(String email, String username, String resetToken) {
        sendEmail(
                email,
                "Password reset request",
                "Hello " + username + ",\n\nUse this reset token to set a new password:\n"
                        + resetToken + "\n\nIf you did not request this, ignore this message."
        );
    }

    private void sendEmail(String to, String subject, String body) {
        try {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(fromAddress);
            message.setTo(to);
            message.setSubject(subject);
            message.setText(body);
            mailSender.send(message);
        } catch (Exception ex) {
            log.error("Async SMTP delivery failed for recipient={} subject={}", to, subject, ex);
        }
    }
}
