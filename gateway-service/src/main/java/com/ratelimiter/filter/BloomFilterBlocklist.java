package com.ratelimiter.filter;

import com.google.common.hash.BloomFilter;
import com.google.common.hash.Funnels;
import jakarta.annotation.PostConstruct;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.ReactiveStringRedisTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;

/**
 * JVM Bloom filter backed by Redis blocklist.
 *
 * Two-layer architecture:
 *   Layer 1 — Bloom filter (JVM heap, ~12MB for 10M entries at 1% FPR)
 *             Negative = definitely NOT blocklisted → skip Redis (99.9% of requests)
 *             Positive = MAYBE blocklisted → confirm with Redis
 *   Layer 2 — Redis blocklist (authoritative, ~100MB)
 *             Only checked on Bloom filter positives (~0.1% of requests)
 *
 * This eliminates ~99.9% of Redis reads for blocklist checks.
 *
 * Bloom filter is rebuilt from Redis every 60 seconds.
 * Abuse Detection Service writes to the Redis blocklist asynchronously.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class BloomFilterBlocklist {

    private static final int EXPECTED_INSERTIONS = 10_000_000; // 10M blocked IPs/keys
    private static final double FALSE_POSITIVE_PROBABILITY = 0.01; // 1%
    private static final String REDIS_BLOCKLIST_KEY = "blocklist:ips";
    private static final String REDIS_BLOCKLIST_UA_KEY = "blocklist:ua_hashes";

    private final ReactiveStringRedisTemplate redisTemplate;

    // Atomic reference allows lock-free swap during rebuild
    private final AtomicReference<BloomFilter<String>> bloomFilter = new AtomicReference<>();

    @PostConstruct
    public void initialize() {
        // Start with an empty filter — first scheduled refresh will populate it
        bloomFilter.set(createEmptyFilter());
        // Eagerly load on startup
        refreshFromRedis();
        log.info("BloomFilterBlocklist initialized. Expected insertions={}, FPR={}%",
                EXPECTED_INSERTIONS, FALSE_POSITIVE_PROBABILITY * 100);
    }

    /**
     * Fast path check — call this on EVERY request before hitting Redis.
     * Returns false if definitely not blocked.
     * Returns true if MAYBE blocked (requires Redis confirmation).
     */
    public boolean mightBeBlocked(String subject) {
        return bloomFilter.get().mightContain(subject);
    }

    /**
     * Authoritative check — only called when Bloom filter returns true.
     * Checks the Redis set for the actual blocklist entry.
     */
    public boolean isDefinitelyBlocked(String subject) {
        Boolean result = redisTemplate.opsForSet()
                .isMember(REDIS_BLOCKLIST_KEY, subject)
                .block(java.time.Duration.ofMillis(50));
        return Boolean.TRUE.equals(result);
    }

    /**
     * Combined check: Bloom filter fast path + Redis confirmation on positive.
     */
    public boolean isBlocked(String subject) {
        if (!mightBeBlocked(subject)) {
            return false; // Bloom filter says definitely not blocked — skip Redis
        }
        // Bloom filter positive — confirm with Redis
        return isDefinitelyBlocked(subject);
    }

    /**
     * Add a new blocked subject to the Bloom filter immediately.
     * (Redis write is handled by Abuse Detection Service)
     */
    public void addToLocalFilter(String subject) {
        bloomFilter.get().put(subject);
    }

    /**
     * Rebuild Bloom filter from Redis every 60 seconds.
     * Uses atomic swap — no downtime during rebuild.
     */
    @Scheduled(fixedDelay = 60_000, initialDelay = 30_000)
    public void refreshFromRedis() {
        try {
            BloomFilter<String> newFilter = createEmptyFilter();
            long count = 0;

            // Scan Redis blocklist set and populate new filter
            var members = redisTemplate.opsForSet().members(REDIS_BLOCKLIST_KEY);
            var membersList = members.collectList().block(java.time.Duration.ofSeconds(10));

            if (membersList != null) {
                for (String member : membersList) {
                    newFilter.put(member);
                    count++;
                }
            }

            // Atomic swap — zero downtime
            bloomFilter.set(newFilter);

            log.info("Bloom filter refreshed from Redis: {} entries loaded", count);
        } catch (Exception e) {
            log.error("Failed to refresh Bloom filter from Redis — keeping existing filter", e);
        }
    }

    private BloomFilter<String> createEmptyFilter() {
        return BloomFilter.create(
                Funnels.stringFunnel(StandardCharsets.UTF_8),
                EXPECTED_INSERTIONS,
                FALSE_POSITIVE_PROBABILITY
        );
    }

    /** For metrics/monitoring */
    public double getExpectedFalsePositiveRate() {
        return bloomFilter.get().expectedFpp();
    }
}
