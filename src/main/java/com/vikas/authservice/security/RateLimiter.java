package com.vikas.authservice.security;

/**
 * Contract for request throttling backed by bounded per-key token buckets.
 */
public interface RateLimiter {

    record RateLimitDecision(boolean allowed, long remainingTokens, long retryAfterSeconds) {}

    RateLimitDecision tryConsume(String key, int requestsPerMinute);

    void clearAll();
}
