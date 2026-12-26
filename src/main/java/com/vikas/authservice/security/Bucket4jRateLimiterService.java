package com.vikas.authservice.security;

import com.github.benmanes.caffeine.cache.Caffeine;
import com.vikas.authservice.config.AuthProperties;
import io.github.bucket4j.Bandwidth;
import io.github.bucket4j.Bucket;
import io.github.bucket4j.BucketConfiguration;
import io.github.bucket4j.ConsumptionProbe;
import io.github.bucket4j.caffeine.Bucket4jCaffeine;
import io.github.bucket4j.caffeine.CaffeineProxyManager;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.concurrent.TimeUnit;

/**
 * Token-bucket rate limiter backed by Bucket4j and a size-bounded Caffeine cache
 * so memory stays capped under spoofed-IP traffic.
 */
@Service
public class Bucket4jRateLimiterService implements RateLimiter {

    private final CaffeineProxyManager<String> proxyManager;

    public Bucket4jRateLimiterService(AuthProperties authProperties) {
        int maxBuckets = Math.max(1000, authProperties.getRateLimit().getMaxBucketsInMemory());
        Caffeine<Object, Object> cacheBuilder = Caffeine.newBuilder()
                .maximumSize(maxBuckets);
        this.proxyManager = Bucket4jCaffeine.<String>builderFor(cacheBuilder).build();
    }

    @Override
    public RateLimitDecision tryConsume(String key, int requestsPerMinute) {
        int limit = Math.max(1, requestsPerMinute);
        BucketConfiguration config = BucketConfiguration.builder()
                .addLimit(Bandwidth.builder()
                        .capacity(limit)
                        .refillGreedy(limit, Duration.ofMinutes(1))
                        .build())
                .build();

        Bucket bucket = proxyManager.getProxy(key, () -> config);
        ConsumptionProbe probe = bucket.tryConsumeAndReturnRemaining(1);
        if (probe.isConsumed()) {
            return new RateLimitDecision(true, probe.getRemainingTokens(), 0);
        }
        long waitSeconds = Math.max(1L, TimeUnit.NANOSECONDS.toSeconds(probe.getNanosToWaitForRefill()) + 1);
        return new RateLimitDecision(false, 0, waitSeconds);
    }

    @Override
    public void clearAll() {
        proxyManager.getCache().invalidateAll();
    }
}
