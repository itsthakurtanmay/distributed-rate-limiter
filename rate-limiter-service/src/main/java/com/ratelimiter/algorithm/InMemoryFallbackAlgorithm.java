package com.ratelimiter.algorithm;

import com.github.benmanes.caffeine.cache.Cache;
import com.github.benmanes.caffeine.cache.Caffeine;
import com.ratelimiter.domain.RateLimitKey;
import com.ratelimiter.domain.RateLimitPolicy;
import com.ratelimiter.domain.RateLimitResult;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * In-memory fixed-window fallback using Caffeine cache.
 *
 * Used ONLY when the Redis circuit breaker is OPEN.
 * Intentionally permissive: allows 150% of normal limit.
 *
 * Rationale: failing open with a looser limit is ALWAYS better than
 * denying all traffic during a Redis outage. The 50% overage is an
 * intentional tradeoff — known, bounded, and recoverable.
 *
 * Limitation: each JVM instance tracks separately — a client can hit
 * N * limit RPS if they distribute across N gateway instances.
 * This is acceptable in degraded mode. The alternative (global consistency)
 * requires cross-instance coordination, which defeats the purpose of a fallback.
 */
@Slf4j
@Component
public class InMemoryFallbackAlgorithm implements RateLimitAlgorithm {

    // key = "redisKey:windowTs", value = current count
    private final Cache<String, AtomicLong> counters = Caffeine.newBuilder()
            .maximumSize(100_000)           // 100K unique keys in memory
            .expireAfterWrite(Duration.ofMinutes(5))
            .build();

    // Tracks window timestamps per key to detect boundary rollovers
    private final ConcurrentHashMap<String, Long> windowTimestamps = new ConcurrentHashMap<>();

    private static final double DEGRADED_MODE_MULTIPLIER = 1.5;

    @Override
    public RateLimitResult tryAcquire(RateLimitKey key, RateLimitPolicy policy) {
        return tryAcquire(key, policy, 1);
    }

    @Override
    public RateLimitResult tryAcquire(RateLimitKey key, RateLimitPolicy policy, int tokens) {
        long startNanos = System.nanoTime();
        long nowEpochSecs = Instant.now().getEpochSecond();
        long windowSecs = policy.windowSeconds();
        long windowTs = (nowEpochSecs / windowSecs) * windowSecs;

        // 150% of normal limit — intentionally permissive in degraded mode
        long degradedLimit = (long) (policy.limitFor(key.getSubjectType()) * DEGRADED_MODE_MULTIPLIER);

        String cacheKey = key.toRedisKey() + ":" + windowTs;

        // Roll window if we're in a new time window
        windowTimestamps.compute(key.toRedisKey(), (k, prevTs) -> {
            if (prevTs != null && prevTs < windowTs) {
                counters.invalidate(cacheKey.replace(":" + windowTs, ":" + prevTs));
            }
            return windowTs;
        });

        AtomicLong counter = counters.get(cacheKey, k -> new AtomicLong(0));
        long newCount = counter.addAndGet(tokens);
        long latencyNanos = System.nanoTime() - startNanos;

        if (newCount <= degradedLimit) {
            log.debug("Fallback allow: key={} count={} limit={}", key.toRedisKey(), newCount, degradedLimit);
            return RateLimitResult.fallback(true, newCount, degradedLimit, latencyNanos);
        }

        log.debug("Fallback deny: key={} count={} limit={}", key.toRedisKey(), newCount, degradedLimit);
        return RateLimitResult.fallback(false, newCount, degradedLimit, latencyNanos);
    }

    @Override
    public RateLimitPolicy.AlgorithmType getAlgorithmType() {
        return RateLimitPolicy.AlgorithmType.FIXED_WINDOW;
    }

    public long getCacheSize() {
        return counters.estimatedSize();
    }
}
