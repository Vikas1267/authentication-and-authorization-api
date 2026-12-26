package com.vikas.authservice.entity;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(name = "audit_logs", indexes = {
        @Index(name = "idx_audit_occurred_at", columnList = "occurred_at"),
        @Index(name = "idx_audit_username", columnList = "username"),
        @Index(name = "idx_audit_event_type", columnList = "eventType")
})
public class AuditLog {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 64)
    private String eventType;

    @Column(length = 100)
    private String username;

    @Column(length = 36)
    private String userPublicId;

    @Column(length = 64)
    private String ipAddress;

    @Column(length = 255)
    private String userAgent;

    @Column(nullable = false)
    private boolean success;

    @Column(length = 500)
    private String details;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private Instant timestamp;

    public AuditLog() {}

    public AuditLog(String eventType, String username, String userPublicId, String ipAddress, String userAgent, boolean success, String details) {
        this.eventType = eventType;
        this.username = username;
        this.userPublicId = userPublicId;
        this.ipAddress = ipAddress;
        this.userAgent = userAgent;
        this.success = success;
        this.details = details;
        this.timestamp = Instant.now();
    }

    public Long getId() { return id; }
    public String getEventType() { return eventType; }
    public String getUsername() { return username; }
    public String getUserPublicId() { return userPublicId; }
    public String getIpAddress() { return ipAddress; }
    public String getUserAgent() { return userAgent; }
    public boolean isSuccess() { return success; }
    public String getDetails() { return details; }
    public Instant getTimestamp() { return timestamp; }
}
