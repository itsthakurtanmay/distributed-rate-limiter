package com.ratelimiter.redis;

import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.DefaultRedisScript;
import org.springframework.scripting.support.ResourceScriptSource;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Loads and executes Lua scripts against Redis.
 *
 * Scripts are loaded once at startup using SCRIPT LOAD (SHA caching).
 * Redis executes each script ATOMICALLY on the target shard —
 * no MULTI/EXEC overhead, no read-modify-write race conditions.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class LuaScriptExecutor {

    private final StringRedisTemplate redisTemplate;

    private DefaultRedisScript<List> slidingWindowScript;
    private DefaultRedisScript<List> tokenBucketScript;

    @PostConstruct
    public void loadScripts() {
        slidingWindowScript = new DefaultRedisScript<>();
        slidingWindowScript.setScriptSource(
                new ResourceScriptSource(new ClassPathResource("scripts/sliding_window.lua")));
        slidingWindowScript.setResultType(List.class);

        tokenBucketScript = new DefaultRedisScript<>();
        tokenBucketScript.setScriptSource(
                new ResourceScriptSource(new ClassPathResource("scripts/token_bucket.lua")));
        tokenBucketScript.setResultType(List.class);

        log.info("Lua scripts loaded — sliding_window.lua, token_bucket.lua");
    }

    /**
     * Execute sliding window check.
     *
     * @param currentKey   current window Redis key
     * @param previousKey  previous window Redis key (same slot via hash tag)
     * @param limit        max requests per window
     * @param windowSecs   window size in seconds
     * @param nowEpochSecs current epoch seconds (from Redis TIME — not client clock)
     * @return [allowed(0|1), estimatedCount, limit]
     */
    public SlidingWindowResult executeSlidingWindow(
            String currentKey, String previousKey,
            long limit, long windowSecs, long nowEpochSecs) {

        List result = redisTemplate.execute(
                slidingWindowScript,
                List.of(currentKey, previousKey),
                String.valueOf(limit),
                String.valueOf(windowSecs),
                String.valueOf(nowEpochSecs)
        );

        if (result == null || result.size() < 3) {
            throw new RedisScriptException("Unexpected Lua script result: " + result);
        }

        boolean allowed = ((Number) result.get(0)).longValue() == 1L;
        long estimated = ((Number) result.get(1)).longValue();
        long lim = ((Number) result.get(2)).longValue();

        return new SlidingWindowResult(allowed, estimated, lim);
    }

    /**
     * Execute token bucket check.
     *
     * @param bucketKey      Redis key for the bucket hash
     * @param capacity       max tokens in bucket
     * @param refillRate     tokens per second
     * @param nowMs          current epoch milliseconds
     * @param tokensRequested usually 1; use higher for weighted endpoints
     * @return [allowed(0|1), remainingTokens, capacity]
     */
    public TokenBucketResult executeTokenBucket(
            String bucketKey, long capacity, double refillRate,
            long nowMs, int tokensRequested) {

        List result = redisTemplate.execute(
                tokenBucketScript,
                List.of(bucketKey),
                String.valueOf(capacity),
                String.valueOf(refillRate),
                String.valueOf(nowMs),
                String.valueOf(tokensRequested)
        );

        if (result == null || result.size() < 3) {
            throw new RedisScriptException("Unexpected token bucket result: " + result);
        }

        boolean allowed = ((Number) result.get(0)).longValue() == 1L;
        long remaining = ((Number) result.get(1)).longValue();
        long cap = ((Number) result.get(2)).longValue();

        return new TokenBucketResult(allowed, remaining, cap);
    }

    public record SlidingWindowResult(boolean allowed, long estimatedCount, long limit) {}
    public record TokenBucketResult(boolean allowed, long remainingTokens, long capacity) {}

    public static class RedisScriptException extends RuntimeException {
        public RedisScriptException(String message) { super(message); }
    }
}
