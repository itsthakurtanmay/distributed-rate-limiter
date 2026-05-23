package com.ratelimiter.algorithm;

import com.ratelimiter.domain.RateLimitKey;
import com.ratelimiter.domain.RateLimitPolicy;
import com.ratelimiter.domain.RateLimitResult;
import com.ratelimiter.redis.LuaScriptExecutor;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;

/**
 * Token bucket algorithm backed by Redis Hash + Lua.
 *
 * State stored as: {tokens: float, last_refill_ts: long} in a Redis Hash.
 * Lua script atomically computes refill and deducts tokens.
 *
 * Best for: file uploads, batch APIs, or any endpoint where bursting
 * is legitimate and you want to allow N * burstMultiplier tokens to accumulate.
 *
 * Tradeoff vs sliding window: stateful per-key, harder to reason about
 * in distributed settings — use only where burst tolerance is explicitly needed.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class TokenBucketAlgorithm implements RateLimitAlgorithm {

    private final LuaScriptExecutor luaScriptExecutor;

    @Override
    public RateLimitResult tryAcquire(RateLimitKey key, RateLimitPolicy policy) {
        return tryAcquire(key, policy, 1);
    }

    @Override
    public RateLimitResult tryAcquire(RateLimitKey key, RateLimitPolicy policy, int tokens) {
        long startNanos = System.nanoTime();

        long capacity = policy.limitFor(key.getSubjectType()) * policy.getBurstMultiplier();
        double refillRate = (double) policy.limitFor(key.getSubjectType()) / policy.windowSeconds();
        String bucketKey = toBucketKey(key);

        LuaScriptExecutor.TokenBucketResult result = luaScriptExecutor.executeTokenBucket(
                bucketKey, capacity, refillRate,
                Instant.now().toEpochMilli(), tokens
        );

        long latencyNanos = System.nanoTime() - startNanos;

        if (result.allowed()) {
            return RateLimitResult.allowed(
                    capacity - result.remainingTokens(), capacity,
                    RateLimitPolicy.AlgorithmType.TOKEN_BUCKET, latencyNanos);
        }

        // Retry after: time to accumulate 'tokens' more
        long retryAfterMs = (long) ((tokens - result.remainingTokens()) / refillRate * 1000);
        return RateLimitResult.denied(
                capacity - result.remainingTokens(), capacity,
                RateLimitPolicy.AlgorithmType.TOKEN_BUCKET,
                key.getSubjectType(),
                Duration.ofMillis(Math.max(100, retryAfterMs)),
                latencyNanos
        );
    }

    @Override
    public RateLimitPolicy.AlgorithmType getAlgorithmType() {
        return RateLimitPolicy.AlgorithmType.TOKEN_BUCKET;
    }

    private String toBucketKey(RateLimitKey key) {
        // Uses same hash-tag format for cluster slot co-location
        return String.format("{%s}.bucket:%s:%s:%s",
                key.getTenantId(),
                key.getSubjectType().name().toLowerCase(),
                key.getSubjectId(),
                key.getEndpoint().replaceAll("[/\\s]", "_"));
    }
}
