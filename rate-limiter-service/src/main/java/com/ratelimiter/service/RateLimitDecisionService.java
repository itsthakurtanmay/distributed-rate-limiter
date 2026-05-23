package com.ratelimiter.service;

import com.ratelimiter.algorithm.InMemoryFallbackAlgorithm;
import com.ratelimiter.algorithm.RateLimitAlgorithm;
import com.ratelimiter.domain.*;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.function.Supplier;

/**
 * Gateway-facing rate limit decision service.
 *
 * Evaluates all dimensions (IP, user, tenant) IN PARALLEL using virtual threads.
 * All three must pass — the first deny wins and is returned immediately.
 *
 * Circuit breaker wraps every Redis call:
 * - CLOSED: calls go to Redis (sliding window or token bucket)
 * - OPEN: falls back to Caffeine local cache at 150% of normal limit
 * - HALF-OPEN: probe after 30s timeout
 *
 * The circuit breaker is named "redis-rate-limiter" — tracks all Redis calls
 * from this service. Open = fail open with local fallback, never fail closed.
 */
@Slf4j
@Service
public class RateLimitDecisionService {

    private final Map<RateLimitPolicy.AlgorithmType, RateLimitAlgorithm> algorithms;
    private final InMemoryFallbackAlgorithm fallback;
    private final PolicyResolver policyResolver;
    private final CircuitBreaker circuitBreaker;
    private final MeterRegistry meterRegistry;
    private final ExecutorService executor;

    public RateLimitDecisionService(
            List<RateLimitAlgorithm> algorithmList,
            InMemoryFallbackAlgorithm fallback,
            PolicyResolver policyResolver,
            CircuitBreakerRegistry circuitBreakerRegistry,
            MeterRegistry meterRegistry) {

        this.fallback = fallback;
        this.policyResolver = policyResolver;
        this.meterRegistry = meterRegistry;
        this.circuitBreaker = circuitBreakerRegistry.circuitBreaker("redis-rate-limiter");

        // Build algorithm lookup map
        Map<RateLimitPolicy.AlgorithmType, RateLimitAlgorithm> map = new java.util.EnumMap<>(RateLimitPolicy.AlgorithmType.class);
        algorithmList.forEach(a -> map.put(a.getAlgorithmType(), a));
        this.algorithms = Map.copyOf(map);

        // Virtual threads for parallel dimension checks — Java 17+
        this.executor = Executors.newVirtualThreadPerTaskExecutor();

        log.info("RateLimitDecisionService initialized. Algorithms: {}", algorithms.keySet());
    }

    /**
     * Evaluate all rate limit dimensions for the given request.
     * Returns a decision with headers and the first-failing dimension.
     */
    public RateLimitDecision evaluate(RateLimitRequest request) {
        long startNanos = System.nanoTime();
        RateLimitPolicy policy = policyResolver.resolve(request);

        if (!policy.isEnabled()) {
            return RateLimitDecision.allow(null);
        }

        long nowEpochSecs = Instant.now().getEpochSecond();
        long windowTs = (nowEpochSecs / policy.windowSeconds()) * policy.windowSeconds();

        // Fan out all dimension checks in parallel
        CompletableFuture<RateLimitResult> ipCheck = CompletableFuture.supplyAsync(
                () -> checkDimension(request.toIpKey(windowTs), policy), executor);

        CompletableFuture<RateLimitResult> userCheck = CompletableFuture.supplyAsync(
                () -> checkDimension(request.toUserKey(windowTs), policy), executor);

        CompletableFuture<RateLimitResult> tenantCheck = CompletableFuture.supplyAsync(
                () -> checkDimension(request.toTenantKey(windowTs), policy), executor);

        // Wait for all — find first deny
        RateLimitResult ipResult = ipCheck.join();
        RateLimitResult userResult = userCheck.join();
        RateLimitResult tenantResult = tenantCheck.join();

        long latencyNanos = System.nanoTime() - startNanos;
        recordMetrics(request, ipResult, userResult, tenantResult, latencyNanos);

        // Return first failing dimension
        for (RateLimitResult result : List.of(ipResult, userResult, tenantResult)) {
            if (!result.isAllowed()) {
                return RateLimitDecision.deny(result);
            }
        }

        return RateLimitDecision.allow(ipResult); // pass — use IP result for headers
    }

    /**
     * Check a single dimension with circuit breaker + fallback.
     */
    private RateLimitResult checkDimension(RateLimitKey key, RateLimitPolicy policy) {
        Supplier<RateLimitResult> redisCall = () -> {
            RateLimitAlgorithm algorithm = algorithms.getOrDefault(
                    policy.getAlgorithmType(), algorithms.get(RateLimitPolicy.AlgorithmType.SLIDING_WINDOW));
            return algorithm.tryAcquire(key, policy);
        };

        try {
            return circuitBreaker.executeSupplier(redisCall);
        } catch (Exception e) {
            log.warn("Circuit breaker open or Redis error for key={}, using fallback. Error: {}",
                    key.toRedisKey(), e.getMessage());
            return fallback.tryAcquire(key, policy);
        }
    }

    private void recordMetrics(RateLimitRequest req,
                                RateLimitResult ip, RateLimitResult user, RateLimitResult tenant,
                                long latencyNanos) {
        // Decision counter — by result + tenant + algorithm
        String result = (ip.isAllowed() && user.isAllowed() && tenant.isAllowed()) ? "allow" : "deny";
        String algorithm = ip.getAlgorithm() != null ? ip.getAlgorithm().name() : "UNKNOWN";
        boolean fallbackUsed = ip.isFallbackUsed() || user.isFallbackUsed() || tenant.isFallbackUsed();

        meterRegistry.counter("rate_limit.decisions",
                "result", result,
                "tenant", req.getTenantId(),
                "algorithm", algorithm,
                "fallback", String.valueOf(fallbackUsed)
        ).increment();

        // Latency histogram — separate for Redis vs local fallback path
        Timer.builder("rate_limit.decision.latency")
                .tag("path", fallbackUsed ? "local" : "redis")
                .publishPercentiles(0.5, 0.95, 0.99)
                .register(meterRegistry)
                .record(latencyNanos, java.util.concurrent.TimeUnit.NANOSECONDS);
    }

    /**
     * Decision result returned to the gateway filter.
     */
    public record RateLimitDecision(boolean allowed, RateLimitResult limitingResult) {
        public static RateLimitDecision allow(RateLimitResult r) {
            return new RateLimitDecision(true, r);
        }
        public static RateLimitDecision deny(RateLimitResult r) {
            return new RateLimitDecision(false, r);
        }
    }
}
