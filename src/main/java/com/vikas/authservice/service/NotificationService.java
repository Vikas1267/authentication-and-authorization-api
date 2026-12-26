package com.vikas.authservice.service;

public interface NotificationService {

    void sendEmailVerification(String email, String username, String verificationToken);

    void sendPasswordReset(String email, String username, String resetToken);
}
