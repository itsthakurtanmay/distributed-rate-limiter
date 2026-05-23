package com.ratelimiter.algorithm;

import com.ratelimiter.domain.RateLimitKey;
import com.ratelimiter.domain.RateLimitPolicy;
import com.ratelimiter.domain.RateLimitResult;

/**
 * Core algorithm abstraction.
 * All rate limiting algorithms implement this interface.
 * The gateway-facing service uses this to swap algorithms per policy.
 */
public interface RateLimitAlgorithm {

    /**
     * Attempt to acquire 1 token for the given key under the given policy.
     */
    RateLimitResult tryAcquire(RateLimitKey key, RateLimitPolicy policy);

    /**
     * Attempt to acquire N tokens (for weighted endpoints, e.g. bulk operations).
     */
    RateLimitResult tryAcquire(RateLimitKey key, RateLimitPolicy policy, int tokens);

    /**
     * The algorithm type this implementation handles.
     */
    RateLimitPolicy.AlgorithmType getAlgorithmType();
}
