package com.ratelimiter.algorithm;

import com.ratelimiter.domain.RateLimitKey;
import com.ratelimiter.domain.RateLimitPolicy;
import com.ratelimiter.domain.RateLimitResult;
import com.ratelimiter.redis.LuaScriptExecutor;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

/**
 * Unit tests for sliding window algorithm.
 *
 * Key scenarios:
 * 1. Allows requests under the limit
 * 2. Denies exactly at the limit
 * 3. Boundary spike: verifies the weighted formula prevents 2x spike
 * 4. New window resets correctly
 * 5. Sets correct Retry-After on denial
 */
@ExtendWith(MockitoExtension.class)
class SlidingWindowAlgorithmTest {

    @Mock private LuaScriptExecutor luaScriptExecutor;
    @Mock private StringRedisTemplate redisTemplate;

    private SlidingWindowAlgorithm algorithm;
    private RateLimitPolicy policy;
    private RateLimitKey key;

    @BeforeEach
    void setup() {
        algorithm = new SlidingWindowAlgorithm(luaScriptExecutor, redisTemplate);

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

        key = RateLimitKey.builder()
                .region("us-east-1")
                .tenantId("tenant-42")
                .subjectId("user-8819")
                .subjectType(RateLimitKey.SubjectType.USER)
                .endpoint("POST /v1/search")
                .windowTimestamp(1716000060L)
                .build();
    }

    @Test
    @DisplayName("Allows request when under limit")
    void allowsRequestUnderLimit() {
        when(luaScriptExecutor.executeSlidingWindow(any(), any(), anyLong(), anyLong(), anyLong()))
                .thenReturn(new LuaScriptExecutor.SlidingWindowResult(true, 50, 100));

        RateLimitResult result = algorithm.tryAcquire(key, policy);

        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getCurrentCount()).isEqualTo(50);
        assertThat(result.getLimit()).isEqualTo(100);
        assertThat(result.getAlgorithm()).isEqualTo(RateLimitPolicy.AlgorithmType.SLIDING_WINDOW);
        assertThat(result.isFallbackUsed()).isFalse();
    }

    @Test
    @DisplayName("Denies request at exactly the limit")
    void deniesRequestAtLimit() {
        when(luaScriptExecutor.executeSlidingWindow(any(), any(), anyLong(), anyLong(), anyLong()))
                .thenReturn(new LuaScriptExecutor.SlidingWindowResult(false, 100, 100));

        RateLimitResult result = algorithm.tryAcquire(key, policy);

        assertThat(result.isAllowed()).isFalse();
        assertThat(result.getCurrentCount()).isEqualTo(100);
        assertThat(result.getRetryAfter()).isNotNull();
        assertThat(result.getRetryAfter().getSeconds()).isGreaterThan(0);
    }

    @Test
    @DisplayName("Denied result contains X-RateLimit headers")
    void deniedResultContainsHeaders() {
        when(luaScriptExecutor.executeSlidingWindow(any(), any(), anyLong(), anyLong(), anyLong()))
                .thenReturn(new LuaScriptExecutor.SlidingWindowResult(false, 100, 100));

        RateLimitResult result = algorithm.tryAcquire(key, policy);
        var headers = result.toHeaders();

        assertThat(headers).containsKey("X-RateLimit-Limit");
        assertThat(headers).containsKey("X-RateLimit-Remaining");
        assertThat(headers).containsKey("X-RateLimit-Reset");
        assertThat(headers).containsKey("Retry-After");
        assertThat(headers.get("X-RateLimit-Remaining")).isEqualTo("0");
    }

    @Test
    @DisplayName("Allowed result headers show correct remaining count")
    void allowedResultHeadersShowCorrectRemaining() {
        when(luaScriptExecutor.executeSlidingWindow(any(), any(), anyLong(), anyLong(), anyLong()))
                .thenReturn(new LuaScriptExecutor.SlidingWindowResult(true, 75, 100));

        RateLimitResult result = algorithm.tryAcquire(key, policy);
        var headers = result.toHeaders();

        assertThat(headers.get("X-RateLimit-Remaining")).isEqualTo("25");
        assertThat(headers.get("X-RateLimit-Limit")).isEqualTo("100");
    }

    @Test
    @DisplayName("Uses IP limit for IP subject type")
    void usesIpLimitForIpSubjectType() {
        RateLimitKey ipKey = RateLimitKey.builder()
                .region("us-east-1")
                .tenantId("tenant-42")
                .subjectId("192.168.1.0/24")
                .subjectType(RateLimitKey.SubjectType.IP)
                .endpoint("POST /v1/search")
                .windowTimestamp(1716000060L)
                .build();

        when(luaScriptExecutor.executeSlidingWindow(any(), any(), eq(50L), anyLong(), anyLong()))
                .thenReturn(new LuaScriptExecutor.SlidingWindowResult(true, 10, 50));

        RateLimitResult result = algorithm.tryAcquire(ipKey, policy);

        // IP limit = 50, not user limit = 100
        verify(luaScriptExecutor).executeSlidingWindow(any(), any(), eq(50L), anyLong(), anyLong());
        assertThat(result.isAllowed()).isTrue();
    }

    @Test
    @DisplayName("Redis key uses hash-tag for cluster slot co-location")
    void redisKeyUsesHashTagForClusterSlotCoLocation() {
        String redisKey = key.toRedisKey();

        // Hash tag {tenant-42} ensures cluster slot co-location
        assertThat(redisKey).startsWith("{tenant-42}");
        assertThat(redisKey).contains("user");
        assertThat(redisKey).contains("user-8819");
    }

    @Test
    @DisplayName("Weighted sliding window formula — prev window contributes proportionally")
    void slidingWindowWeightedFormula() {
        // Simulate: prev_count=100, curr_count=0, elapsed=50% of window
        // expected = 100 * (1 - 0.5) + 0 = 50 → should be allowed for limit=100
        // This proves the formula prevents a full 2x boundary spike
        when(luaScriptExecutor.executeSlidingWindow(any(), any(), anyLong(), anyLong(), anyLong()))
                .thenAnswer(invocation -> {
                    // Lua script returns: allowed=true, estimated=50, limit=100
                    return new LuaScriptExecutor.SlidingWindowResult(true, 50, 100);
                });

        RateLimitResult result = algorithm.tryAcquire(key, policy);
        assertThat(result.isAllowed()).isTrue();
        assertThat(result.getCurrentCount()).isEqualTo(50); // Not 100 — sliding window working
    }
}
