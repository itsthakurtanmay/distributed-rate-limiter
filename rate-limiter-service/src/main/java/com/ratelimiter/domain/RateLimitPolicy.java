package com.ratelimiter.domain;

import lombok.Builder;
import lombok.Value;

import java.time.Duration;

/**
 * Resolved rate limit policy for a given request.
 * Loaded from the config store (etcd) and cached in-memory by PolicyResolver.
 * Hot-reloaded via etcd watches — no service restart required.
 */
@Value
@Builder
public class RateLimitPolicy {

    String policyId;
    long requestsPerWindow;
    Duration window;
    long burstMultiplier;           // token bucket: allows N * multiplier tokens to accumulate
    AlgorithmType algorithmType;
    DegradedModePolicy degradedMode;
    long ipLimitPerWindow;
    long userLimitPerWindow;
    long tenantLimitPerWindow;

    @Builder.Default
    boolean enabled = true;

    public long windowSeconds() {
        return window.getSeconds();
    }

    /**
     * Returns the effective limit for a given subject type.
     * Tenant limits are typically higher than per-user limits.
     */
    public long limitFor(RateLimitKey.SubjectType subjectType) {
        return switch (subjectType) {
            case IP -> ipLimitPerWindow > 0 ? ipLimitPerWindow : requestsPerWindow;
            case USER, API_KEY -> userLimitPerWindow > 0 ? userLimitPerWindow : requestsPerWindow;
            case TENANT -> tenantLimitPerWindow > 0 ? tenantLimitPerWindow : requestsPerWindow * 100L;
        };
    }

    public enum AlgorithmType {
        SLIDING_WINDOW,     // default — Cloudflare-style two-counter approximation
        TOKEN_BUCKET,       // burst-tolerant APIs
        FIXED_WINDOW        // Redis degraded mode fallback only
    }

    public enum DegradedModePolicy {
        FAIL_OPEN,          // allow requests at 150% limit when Redis is down
        FAIL_CLOSED         // deny all requests when Redis is down (high-security APIs)
    }
}
