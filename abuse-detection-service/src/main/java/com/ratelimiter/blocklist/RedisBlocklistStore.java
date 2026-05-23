package com.ratelimiter.blocklist;

import io.micrometer.core.instrument.MeterRegistry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;

/**
 * Authoritative Redis blocklist store.
 *
 * Written by the Abuse Detection Service when a client is confirmed abusive.
 * Read by the API Gateway (via BloomFilterBlocklist) on every request.
 *
 * Redis data model:
 *   SET  blocklist:ips          → {ip1, ip2, ...}  (no TTL — permanent until manually removed)
 *   SET  blocklist:ua_hashes    → {hash1, hash2, ...}
 *   SET  blocklist:fingerprints → {fp1, fp2, ...}
 *   STRING blocklist:ip:ttl:{ip} → "blocked" (with TTL = block duration)
 *
 * TTL design: the SET member never expires automatically (SADD has no per-member TTL).
 * Instead, we use a separate key with TTL for expiry tracking.
 * A cleanup job (BlocklistCleanupJob) removes expired entries from the SET.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RedisBlocklistStore {

    private static final String IP_BLOCKLIST_KEY = "blocklist:ips";
    private static final String UA_BLOCKLIST_KEY = "blocklist:ua_hashes";
    private static final String FP_BLOCKLIST_KEY = "blocklist:fingerprints";
    private static final String BLOCKLIST_AUDIT_PREFIX = "blocklist:audit:";

    private final StringRedisTemplate redisTemplate;
    private final MeterRegistry meterRegistry;

    /**
     * Block an IP address.
     */
    public void blockIp(String ip, Duration duration, String reason) {
        addToBlocklist(IP_BLOCKLIST_KEY, ip, duration, reason, "ip");
    }

    /**
     * Block by User-Agent hash.
     */
    public void blockUserAgent(String uaHash, Duration duration, String reason) {
        addToBlocklist(UA_BLOCKLIST_KEY, uaHash, duration, reason, "ua");
    }

    /**
     * Block by composite fingerprint.
     */
    public void blockFingerprint(String fingerprint, Duration duration, String reason) {
        addToBlocklist(FP_BLOCKLIST_KEY, fingerprint, duration, reason, "fingerprint");
    }

    /**
     * Remove an entry from the blocklist (admin unblock).
     */
    public void unblock(String subject) {
        redisTemplate.opsForSet().remove(IP_BLOCKLIST_KEY, subject);
        redisTemplate.opsForSet().remove(UA_BLOCKLIST_KEY, subject);
        redisTemplate.opsForSet().remove(FP_BLOCKLIST_KEY, subject);
        log.info("Unblocked subject: {}", subject);
    }

    /**
     * Check if an IP is blocked.
     */
    public boolean isIpBlocked(String ip) {
        // Check TTL key first — if expired, not blocked
        Boolean ttlKeyExists = redisTemplate.hasKey("blocklist:ip:ttl:" + ip);
        if (!Boolean.TRUE.equals(ttlKeyExists)) {
            // TTL expired — clean up stale set member
            redisTemplate.opsForSet().remove(IP_BLOCKLIST_KEY, ip);
            return false;
        }
        return Boolean.TRUE.equals(
                redisTemplate.opsForSet().isMember(IP_BLOCKLIST_KEY, ip));
    }

    /**
     * Get blocklist size for monitoring.
     */
    public long getBlocklistSize() {
        Long size = redisTemplate.opsForSet().size(IP_BLOCKLIST_KEY);
        return size != null ? size : 0;
    }

    private void addToBlocklist(String setKey, String subject,
                                 Duration duration, String reason, String type) {
        try {
            // Add to blocklist set
            redisTemplate.opsForSet().add(setKey, subject);

            // Set TTL tracking key
            redisTemplate.opsForValue().set(
                    "blocklist:" + type + ":ttl:" + subject,
                    "blocked",
                    duration
            );

            // Write audit log entry to Redis (last 1000 entries as a list)
            String auditEntry = String.format(
                    "{\"subject\":\"%s\",\"type\":\"%s\",\"reason\":\"%s\",\"blockedAt\":\"%s\",\"durationSeconds\":%d}",
                    subject, type, reason, Instant.now(), duration.getSeconds()
            );
            redisTemplate.opsForList().leftPush(BLOCKLIST_AUDIT_PREFIX + "log", auditEntry);
            redisTemplate.opsForList().trim(BLOCKLIST_AUDIT_PREFIX + "log", 0, 999);

            log.warn("BLOCKLIST ADD: type={} subject={} reason={} duration={}",
                    type, subject, reason, duration);

            meterRegistry.counter("blocklist.additions",
                    "type", type, "reason", reason).increment();

        } catch (Exception e) {
            log.error("Failed to write to Redis blocklist: type={} subject={} error={}",
                    type, subject, e.getMessage());
        }
    }
}
