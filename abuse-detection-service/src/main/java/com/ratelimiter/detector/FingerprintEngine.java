package com.ratelimiter.detector;

import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Composite client fingerprinting engine.
 *
 * A sophisticated client rotating IPs still leaves behavioral fingerprints.
 * This engine computes a composite identity that survives IP rotation.
 *
 * Fingerprint components (Phase 3 implementation):
 *   - User-Agent hash (SHA-256 first 16 chars)
 *   - TLS JA3 fingerprint (client hello signature — requires nginx $ssl_ja3 variable)
 *   - IP subnet (/24 for IPv4, /64 for IPv6) — catches subnet-level rotation
 *   - Accept-Language header pattern
 *
 * Phase 3 simplified: UA hash + IP subnet (JA3 requires nginx config changes)
 *
 * Known-bad fingerprints stored in Redis set "blocklist:fingerprints".
 * Local cache avoids Redis on every request — refreshed every 60 seconds.
 */
@Slf4j
@Component
public class FingerprintEngine {

    private static final String KNOWN_BAD_FINGERPRINTS_KEY = "blocklist:fingerprints";
    private static final String KNOWN_BAD_UA_HASHES_KEY = "blocklist:ua_hashes";
    private static final Duration CACHE_TTL = Duration.ofMinutes(1);

    private final StringRedisTemplate redisTemplate;

    // Local cache of known-bad fingerprints — reduces Redis calls by ~99%
    private final Set<String> localBadFingerprints = ConcurrentHashMap.newKeySet();
    private final Set<String> localBadUaHashes = ConcurrentHashMap.newKeySet();
    private volatile long lastRefreshMs = 0;

    public FingerprintEngine(StringRedisTemplate redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    /**
     * Compute a composite fingerprint from available signals.
     * Returns a stable identity string for the client.
     */
    public String computeFingerprint(String userAgentHash, String ipSubnet,
                                      String ja3Fingerprint, String acceptLanguage) {
        // Combine available signals — order matters for consistency
        StringBuilder sb = new StringBuilder();
        sb.append(userAgentHash != null ? userAgentHash : "no-ua");
        sb.append("|");
        sb.append(ipSubnet != null ? ipSubnet : "no-subnet");

        if (ja3Fingerprint != null && !ja3Fingerprint.isBlank()) {
            sb.append("|").append(ja3Fingerprint);
        }

        if (acceptLanguage != null && !acceptLanguage.isBlank()) {
            // Normalize — just the language codes, not quality values
            String normalizedLang = acceptLanguage.replaceAll("q=[0-9.]+", "")
                    .replaceAll("\\s", "");
            sb.append("|").append(normalizedLang);
        }

        // Final fingerprint is SHA-256 of combined signals
        return hashString(sb.toString());
    }

    /**
     * Check if this fingerprint or UA hash matches known-bad patterns.
     */
    public boolean isKnownBadFingerprint(String fingerprint) {
        refreshCacheIfStale();
        return localBadFingerprints.contains(fingerprint);
    }

    public boolean isKnownBadUserAgent(String uaHash) {
        refreshCacheIfStale();
        return localBadUaHashes.contains(uaHash);
    }

    /**
     * Add a fingerprint to the known-bad set.
     * Called by the abuse detection pipeline when a client is confirmed abusive.
     */
    public void addBadFingerprint(String fingerprint, Duration blockDuration) {
        localBadFingerprints.add(fingerprint);
        try {
            redisTemplate.opsForSet().add(KNOWN_BAD_FINGERPRINTS_KEY, fingerprint);
            // Set TTL on the member's expiry tracking key
            redisTemplate.opsForValue().set(
                    "blocklist:fp:ttl:" + fingerprint,
                    "blocked",
                    blockDuration
            );
            log.info("Added bad fingerprint to blocklist: fp={} blockDuration={}", fingerprint, blockDuration);
        } catch (Exception e) {
            log.error("Failed to persist bad fingerprint to Redis: {}", e.getMessage());
        }
    }

    public void addBadUserAgent(String uaHash, Duration blockDuration) {
        localBadUaHashes.add(uaHash);
        try {
            redisTemplate.opsForSet().add(KNOWN_BAD_UA_HASHES_KEY, uaHash);
            redisTemplate.opsForValue().set(
                    "blocklist:ua:ttl:" + uaHash, "blocked", blockDuration);
        } catch (Exception e) {
            log.error("Failed to persist bad UA hash to Redis: {}", e.getMessage());
        }
    }

    private void refreshCacheIfStale() {
        long now = System.currentTimeMillis();
        if (now - lastRefreshMs < CACHE_TTL.toMillis()) return;

        try {
            Set<String> fps = redisTemplate.opsForSet().members(KNOWN_BAD_FINGERPRINTS_KEY);
            Set<String> uas = redisTemplate.opsForSet().members(KNOWN_BAD_UA_HASHES_KEY);
            if (fps != null) { localBadFingerprints.clear(); localBadFingerprints.addAll(fps); }
            if (uas != null) { localBadUaHashes.clear(); localBadUaHashes.addAll(uas); }
            lastRefreshMs = now;
        } catch (Exception e) {
            log.warn("Failed to refresh fingerprint cache from Redis: {}", e.getMessage());
        }
    }

    private String hashString(String input) {
        try {
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(input.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(hash).substring(0, 24);
        } catch (Exception e) {
            return "fp-error";
        }
    }
}
