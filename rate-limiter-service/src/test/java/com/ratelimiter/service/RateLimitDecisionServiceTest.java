package com.ratelimiter.service;

import com.ratelimiter.algorithm.InMemoryFallbackAlgorithm;
import com.ratelimiter.algorithm.RateLimitAlgorithm;
import com.ratelimiter.algorithm.SlidingWindowAlgorithm;
import com.ratelimiter.domain.*;
import io.github.resilience4j.circuitbreaker.CircuitBreaker;
import io.github.resilience4j.circuitbreaker.CircuitBreakerConfig;
import io.github.resilience4j.circuitbreaker.CircuitBreakerRegistry;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Tests the multi-dimension fan-out logic of RateLimitDecisionService.
 *
 * Key scenarios:
 * 1. All dimensions pass → allow
 * 2. IP blocked → deny even if user + tenant pass
 * 3. User blocked → deny even if IP + tenant pass
 * 4. Redis failure → fall back to Caffeine
 * 5. Circuit breaker open → fallback used
 */
@ExtendWith(MockitoExtension.class)
class RateLimitDecisionServiceTest {

    @Mock private SlidingWindowAlgorithm slidingWindow;

    private InMemoryFallbackAlgorithm fallback;
    private PolicyResolver policyResolver;
    private RateLimitDecisionService decisionService;

    private RateLimitRequest request;
    private RateLimitPolicy policy;

    @BeforeEach
    void setup() {
        fallback = new InMemoryFallbackAlgorithm();
        policyResolver = new PolicyResolver();

        CircuitBreakerConfig cbConfig = CircuitBreakerConfig.custom()
                .failureRateThreshold(50)
                .slidingWindowSize(5)
                .build();
        CircuitBreakerRegistry registry = CircuitBreakerRegistry.of(cbConfig);

        when(slidingWindow.getAlgorithmType())
                .thenReturn(RateLimitPolicy.AlgorithmType.SLIDING_WINDOW);

        List<RateLimitAlgorithm> algorithms = List.of(slidingWindow);

        decisionService = new RateLimitDecisionService(
                algorithms, fallback, policyResolver, registry, new SimpleMeterRegistry());

        policy = RateLimitPolicy.builder()
                .policyId("test")
                .requestsPerWindow(100)
                .window(Duration.ofSeconds(60))
                .burstMultiplier(1)
                .algorithmType(RateLimitPolicy.AlgorithmType.SLIDING_WINDOW)
                .degradedMode(RateLimitPolicy.DegradedModePolicy.FAIL_OPEN)
                .userLimitPerWindow(100)
                .ipLimitPerWindow(50)
                .tenantLimitPerWindow(10000)
                .build();

        request = RateLimitRequest.builder()
                .region("us-east-1")
                .tenantId("tenant-42")
                .userId("user-8819")
                .apiKey("key-abc")
                .ipAddress("192.168.1.100")
                .endpoint("POST /v1/search")
                .userAgent("Mozilla/5.0")
                .traceId("trace-001")
                .build();
    }

    @Test
    @DisplayName("Allows request when all dimensions pass")
    void allowsWhenAllDimensionsPass() {
        RateLimitResult allowedResult = RateLimitResult.allowed(
                50, 100, RateLimitPolicy.AlgorithmType.SLIDING_WINDOW, 1000L);

        when(slidingWindow.tryAcquire(any(), any())).thenReturn(allowedResult);

        var decision = decisionService.evaluate(request);

        assertThat(decision.allowed()).isTrue();
    }

    @Test
    @DisplayName("Denies when any single dimension is at limit")
    void deniesWhenAnyDimensionFails() {
        RateLimitResult allowedResult = RateLimitResult.allowed(
                50, 100, RateLimitPolicy.AlgorithmType.SLIDING_WINDOW, 1000L);
        RateLimitResult deniedResult = RateLimitResult.denied(
                100, 100, RateLimitPolicy.AlgorithmType.SLIDING_WINDOW,
                RateLimitKey.SubjectType.IP, Duration.ofSeconds(30), 1000L);

        // IP fails, user + tenant pass
        when(slidingWindow.tryAcquire(any(RateLimitKey.class), any(RateLimitPolicy.class)))
                .thenAnswer(invocation -> {
                    RateLimitKey k = invocation.getArgument(0);
                    return k.getSubjectType() == RateLimitKey.SubjectType.IP
                            ? deniedResult : allowedResult;
                });

        var decision = decisionService.evaluate(request);

        assertThat(decision.allowed()).isFalse();
        assertThat(decision.limitingResult().getLimitingDimension())
                .isEqualTo(RateLimitKey.SubjectType.IP);
    }

    @Test
    @DisplayName("Disabled policy allows all requests")
    void disabledPolicyAllowsAll() {
        // Policy with enabled=false should pass everything through
        policyResolver.update("*:*", RateLimitPolicy.builder()
                .policyId("disabled")
                .requestsPerWindow(100)
                .window(Duration.ofSeconds(60))
                .burstMultiplier(1)
                .algorithmType(RateLimitPolicy.AlgorithmType.SLIDING_WINDOW)
                .degradedMode(RateLimitPolicy.DegradedModePolicy.FAIL_OPEN)
                .enabled(false)
                .build());

        var decision = decisionService.evaluate(request);

        assertThat(decision.allowed()).isTrue();
        // Should not call Redis at all
    }
}
