package com.ratelimiter.consumer;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ratelimiter.blocklist.RedisBlocklistStore;
import com.ratelimiter.detector.FingerprintEngine;
import com.ratelimiter.detector.VelocityAnomalyDetector;
import com.ratelimiter.domain.AbuseSignal;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.apache.kafka.clients.consumer.ConsumerRecord;
import org.springframework.kafka.annotation.KafkaListener;
import org.springframework.kafka.support.Acknowledgment;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Kafka consumer for the "rate-events" topic.
 *
 * This is the heart of the abuse detection pipeline — runs entirely
 * OFF the hot path. The gateway emits events fire-and-forget; this
 * consumer processes them asynchronously.
 *
 * Pipeline per event:
 *   1. Deserialize RateEvent JSON
 *   2. Aggregate RPS per client using a 1-second sliding window
 *   3. Run EWMA velocity anomaly check
 *   4. Run fingerprint check against known-bad set
 *   5. If abuse detected: write to Redis blocklist
 *   6. Acknowledge Kafka offset
 *
 * Consumer lag handling:
 *   - Normal (< 10K): full pipeline
 *   - Degraded (> 100K): skip EWMA + fingerprint, IP reputation only
 *
 * Partition assignment: 1 partition per consumer instance.
 * Scale by adding consumer instances (up to partition count = 12).
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RateEventConsumer {

    private static final String RATE_EVENTS_TOPIC = "rate-events";
    private static final String CONSUMER_GROUP = "abuse-detection-group";

    // 1-second request counters per client: clientId → {windowTs → count}
    private final ConcurrentHashMap<String, ConcurrentHashMap<Long, AtomicLong>> requestCounters
            = new ConcurrentHashMap<>();

    private final VelocityAnomalyDetector velocityDetector;
    private final FingerprintEngine fingerprintEngine;
    private final RedisBlocklistStore blocklistStore;
    private final ObjectMapper objectMapper;
    private final MeterRegistry meterRegistry;

    // Degraded mode when consumer lag is too high
    private volatile boolean degradedMode = false;

    @KafkaListener(
            topics = RATE_EVENTS_TOPIC,
            groupId = CONSUMER_GROUP,
            concurrency = "3"  // 3 threads per instance; total threads = 3 * instances
    )
    public void consume(ConsumerRecord<String, String> record, Acknowledgment ack) {
        try {
            processRecord(record);
        } catch (Exception e) {
            log.error("Error processing rate event: partition={} offset={} error={}",
                    record.partition(), record.offset(), e.getMessage());
            meterRegistry.counter("abuse.consumer.errors").increment();
        } finally {
            // Always ack — we don't want poison pills to block processing
            ack.acknowledge();
        }
    }

    private void processRecord(ConsumerRecord<String, String> record) throws Exception {
        Map<String, Object> event = objectMapper.readValue(record.value(), Map.class);

        String tenantId = (String) event.getOrDefault("tenantId", "unknown");
        String ipAddress = (String) event.getOrDefault("ipAddress", "unknown");
        String userId = (String) event.getOrDefault("userId", "unknown");
        String userAgentHash = (String) event.getOrDefault("userAgentHash", "unknown");
        String ja3Fingerprint = (String) event.getOrDefault("ja3Fingerprint", null);
        String ipSubnet = (String) event.getOrDefault("ipSubnet", "unknown");
        String endpoint = (String) event.getOrDefault("endpoint", "unknown");

        meterRegistry.counter("abuse.consumer.events.processed",
                "tenant", tenantId).increment();

        // 1. Compute RPS for this client over the last second
        long currentRps = computeRps(ipAddress);

        // 2. EWMA velocity check — skip in degraded mode
        if (!degradedMode) {
            AbuseSignal velocitySignal = velocityDetector.evaluate(ipAddress, tenantId, currentRps);

            if (!velocitySignal.isClean()) {
                handleAbuseSignal(velocitySignal, ipAddress, userAgentHash);
            }

            // Also check per-user velocity
            long userRps = computeRps(userId);
            AbuseSignal userVelocitySignal = velocityDetector.evaluate(userId, tenantId, userRps);
            if (!userVelocitySignal.isClean() && userVelocitySignal.shouldBlock()) {
                handleAbuseSignal(userVelocitySignal, userId, userAgentHash);
            }
        }

        // 3. Fingerprint check — always run (stateless, fast)
        String fingerprint = fingerprintEngine.computeFingerprint(
                userAgentHash, ipSubnet, ja3Fingerprint, null);

        if (fingerprintEngine.isKnownBadFingerprint(fingerprint)) {
            AbuseSignal fpSignal = AbuseSignal.fingerprintMatch(ipAddress, tenantId);
            handleAbuseSignal(fpSignal, ipAddress, userAgentHash);
        }

        if (fingerprintEngine.isKnownBadUserAgent(userAgentHash)) {
            AbuseSignal uaSignal = AbuseSignal.fingerprintMatch(userAgentHash, tenantId);
            handleAbuseSignal(uaSignal, ipAddress, userAgentHash);
        }
    }

    private void handleAbuseSignal(AbuseSignal signal, String ipAddress, String uaHash) {
        log.warn("Abuse signal: type={} client={} tenant={} shouldBlock={}",
                signal.getAbuseType(), signal.getClientId(),
                signal.getTenantId(), signal.shouldBlock());

        meterRegistry.counter("abuse.signals",
                "type", signal.getAbuseType().name(),
                "blocked", String.valueOf(signal.shouldBlock())).increment();

        if (signal.shouldBlock()) {
            Duration blockDuration = computeBlockDuration(signal);
            blocklistStore.blockIp(ipAddress, blockDuration, signal.getAbuseType().name());

            if (uaHash != null && !uaHash.equals("unknown")) {
                blocklistStore.blockUserAgent(uaHash, blockDuration, signal.getAbuseType().name());
            }

            log.warn("BLOCKED: ip={} ua={} duration={} reason={}",
                    ipAddress, uaHash, blockDuration, signal.getAbuseType());
        }
    }

    /**
     * Compute approximate RPS for a client using a 1-second bucket.
     * Buckets older than 10 seconds are cleaned up to prevent memory leak.
     */
    private long computeRps(String clientId) {
        long nowSecond = Instant.now().getEpochSecond();
        ConcurrentHashMap<Long, AtomicLong> buckets = requestCounters
                .computeIfAbsent(clientId, k -> new ConcurrentHashMap<>());

        // Increment current second's bucket
        buckets.computeIfAbsent(nowSecond, k -> new AtomicLong(0)).incrementAndGet();

        // Sum last 5 seconds for a smoothed RPS
        long total = 0;
        for (long t = nowSecond - 4; t <= nowSecond; t++) {
            AtomicLong bucket = buckets.get(t);
            if (bucket != null) total += bucket.get();
        }

        // Cleanup old buckets (keep last 10 seconds only)
        buckets.keySet().removeIf(ts -> ts < nowSecond - 10);

        return total / 5; // average RPS over 5-second window
    }

    private Duration computeBlockDuration(AbuseSignal signal) {
        // Exponential backoff based on severity
        return switch (signal.getAbuseType()) {
            case VELOCITY_ANOMALY -> signal.getDeviationFactor() > 100
                    ? Duration.ofHours(24) : Duration.ofHours(1);
            case KNOWN_FINGERPRINT -> Duration.ofDays(7);
            case CREDENTIAL_STUFFING -> Duration.ofHours(24);
            case SCRAPING_PATTERN -> Duration.ofHours(6);
            default -> Duration.ofHours(1);
        };
    }

    /** Called by a monitoring job when consumer lag exceeds 100K */
    public void setDegradedMode(boolean degraded) {
        this.degradedMode = degraded;
        log.warn("Abuse detection degraded mode: {}", degraded);
        meterRegistry.gauge("abuse.consumer.degraded_mode",
                degraded ? 1 : 0);
    }

    public boolean isDegradedMode() {
        return degradedMode;
    }
}
