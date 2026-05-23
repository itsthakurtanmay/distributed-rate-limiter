package com.ratelimiter.detector;

import com.ratelimiter.domain.AbuseSignal;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.concurrent.ConcurrentHashMap;

/**
 * EWMA (Exponentially Weighted Moving Average) velocity anomaly detector.
 *
 * Detects clients that suddenly spike their request rate far above their
 * historical baseline — even if they stay under the configured rate limit.
 *
 * A client at 10 RPS baseline suddenly hitting 500 RPS is suspicious,
 * even if the limit is 1000 RPS. Hard thresholds miss this entirely.
 *
 * EWMA formula:
 *   new_ewma = alpha * current_value + (1 - alpha) * old_ewma
 *   alpha = 0.1 → ~10 second response window (smoothed over ~10 data points)
 *
 * Deviation = |current - ewma| / ewma
 * Alert threshold: 10x deviation AND current > 100 RPS
 * Block threshold:  50x deviation AND current > 500 RPS
 *
 * State stored in Redis with 24h TTL — persists across service restarts.
 * Local ConcurrentHashMap caches recent values to reduce Redis round-trips.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class VelocityAnomalyDetector {

    private static final double EWMA_ALPHA = 0.1;      // Smoothing factor
    private static final double ALERT_DEVIATION = 10.0; // 10x spike → alert
    private static final double BLOCK_DEVIATION = 50.0; // 50x spike → block
    private static final long ALERT_MIN_RPS = 100L;     // Don't alert on low-volume anomalies
    private static final long BLOCK_MIN_RPS = 500L;

    private static final String EWMA_KEY_PREFIX = "abuse:ewma:";
    private static final Duration EWMA_TTL = Duration.ofHours(24);

    private final StringRedisTemplate redisTemplate;
    private final MeterRegistry meterRegistry;

    // Local L1 cache to avoid Redis on every single event
    private final ConcurrentHashMap<String, Double> localEwmaCache = new ConcurrentHashMap<>();

    /**
     * Evaluate a client's current RPS against their EWMA baseline.
     *
     * @param clientId  IP address, user ID, or composite fingerprint
     * @param tenantId  tenant for contextual reporting
     * @param currentRps current requests-per-second measurement
     * @return AbuseSignal.clean() if normal, otherwise anomaly signal
     */
    public AbuseSignal evaluate(String clientId, String tenantId, long currentRps) {
        String redisKey = EWMA_KEY_PREFIX + clientId;

        double historicalEwma = loadEwma(redisKey, currentRps);
        double newEwma = EWMA_ALPHA * currentRps + (1.0 - EWMA_ALPHA) * historicalEwma;

        // Persist updated EWMA
        saveEwma(redisKey, newEwma);

        // Skip anomaly check for very low volumes — avoid noise
        if (currentRps < 10 || historicalEwma < 1.0) {
            return AbuseSignal.clean();
        }

        double deviation = Math.abs(currentRps - historicalEwma) / historicalEwma;

        // Record deviation metric for dashboards
        meterRegistry.summary("abuse.velocity.deviation",
                "tenant", tenantId).record(deviation);

        if (deviation >= BLOCK_DEVIATION && currentRps >= BLOCK_MIN_RPS) {
            log.warn("ABUSE BLOCK: clientId={} tenant={} deviation={}x currentRps={} ewma={}",
                    clientId, tenantId, String.format("%.1f", deviation), currentRps,
                    String.format("%.1f", historicalEwma));

            meterRegistry.counter("abuse.detection.signals",
                    "type", "VELOCITY_ANOMALY",
                    "severity", "BLOCK",
                    "tenant", tenantId).increment();

            return AbuseSignal.velocityAnomaly(clientId, tenantId, deviation,
                    currentRps, historicalEwma);
        }

        if (deviation >= ALERT_DEVIATION && currentRps >= ALERT_MIN_RPS) {
            log.warn("ABUSE ALERT: clientId={} tenant={} deviation={}x currentRps={} ewma={}",
                    clientId, tenantId, String.format("%.1f", deviation), currentRps,
                    String.format("%.1f", historicalEwma));

            meterRegistry.counter("abuse.detection.signals",
                    "type", "VELOCITY_ANOMALY",
                    "severity", "ALERT",
                    "tenant", tenantId).increment();

            // Alert only — don't block yet (could be legitimate traffic spike)
            return AbuseSignal.velocityAnomaly(clientId, tenantId, deviation,
                    currentRps, historicalEwma);
        }

        return AbuseSignal.clean();
    }

    private double loadEwma(String redisKey, long currentRps) {
        // Check local cache first
        Double cached = localEwmaCache.get(redisKey);
        if (cached != null) return cached;

        // Fall back to Redis
        try {
            String stored = redisTemplate.opsForValue().get(redisKey);
            if (stored != null) {
                double val = Double.parseDouble(stored);
                localEwmaCache.put(redisKey, val);
                return val;
            }
        } catch (Exception e) {
            log.warn("Failed to load EWMA from Redis for key={}: {}", redisKey, e.getMessage());
        }

        // First observation — seed with current value
        return currentRps;
    }

    private void saveEwma(String redisKey, double ewma) {
        localEwmaCache.put(redisKey, ewma);
        try {
            redisTemplate.opsForValue().set(redisKey, String.valueOf(ewma), EWMA_TTL);
        } catch (Exception e) {
            log.warn("Failed to persist EWMA to Redis for key={}: {}", redisKey, e.getMessage());
            // Local cache still updated — partial degradation, not failure
        }
    }
}
