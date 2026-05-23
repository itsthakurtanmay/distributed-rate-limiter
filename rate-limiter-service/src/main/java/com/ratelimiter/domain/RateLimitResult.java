package com.ratelimiter.domain;

import lombok.Builder;
import lombok.Value;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

/**
 * Result of a single rate limit check.
 * Carries all information needed to set standard X-RateLimit-* response headers
 * and to emit metrics.
 */
@Value
@Builder
public class RateLimitResult {

    boolean allowed;
    long currentCount;
    long limit;
    Duration retryAfter;                    // populated only when !allowed
    RateLimitPolicy.AlgorithmType algorithm;
    RateLimitKey.SubjectType limitingDimension; // which dimension triggered the deny
    boolean fallbackUsed;                   // true = Caffeine local cache was used
    long latencyNanos;

    /**
     * Generates the standard RFC-compliant rate limit response headers.
     * X-RateLimit-Remaining is always >= 0 (no negative values to clients).
     */
    public Map<String, String> toHeaders() {
        Map<String, String> headers = new HashMap<>();
        headers.put("X-RateLimit-Limit", String.valueOf(limit));
        headers.put("X-RateLimit-Remaining", String.valueOf(Math.max(0, limit - currentCount)));

        if (!allowed && retryAfter != null) {
            long resetEpoch = Instant.now().plusSeconds(retryAfter.getSeconds()).getEpochSecond();
            headers.put("X-RateLimit-Reset", String.valueOf(resetEpoch));
            headers.put("Retry-After", String.valueOf(retryAfter.getSeconds()));
        }

        headers.put("X-RateLimit-Algorithm", algorithm != null ? algorithm.name() : "UNKNOWN");
        return headers;
    }

    public static RateLimitResult allowed(long current, long limit,
                                           RateLimitPolicy.AlgorithmType algo, long latencyNanos) {
        return RateLimitResult.builder()
                .allowed(true)
                .currentCount(current)
                .limit(limit)
                .algorithm(algo)
                .fallbackUsed(false)
                .latencyNanos(latencyNanos)
                .build();
    }

    public static RateLimitResult denied(long current, long limit,
                                          RateLimitPolicy.AlgorithmType algo,
                                          RateLimitKey.SubjectType dimension,
                                          Duration retryAfter, long latencyNanos) {
        return RateLimitResult.builder()
                .allowed(false)
                .currentCount(current)
                .limit(limit)
                .algorithm(algo)
                .limitingDimension(dimension)
                .retryAfter(retryAfter)
                .latencyNanos(latencyNanos)
                .build();
    }

    public static RateLimitResult fallback(boolean allowed, long current, long limit, long latencyNanos) {
        return RateLimitResult.builder()
                .allowed(allowed)
                .currentCount(current)
                .limit(limit)
                .algorithm(RateLimitPolicy.AlgorithmType.FIXED_WINDOW)
                .fallbackUsed(true)
                .latencyNanos(latencyNanos)
                .build();
    }
}
