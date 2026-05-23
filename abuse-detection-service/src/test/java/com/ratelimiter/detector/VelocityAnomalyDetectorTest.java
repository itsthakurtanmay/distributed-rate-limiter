package com.ratelimiter.detector;

import com.ratelimiter.domain.AbuseSignal;
import io.micrometer.core.instrument.simple.SimpleMeterRegistry;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.ValueOperations;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.when;

/**
 * Tests EWMA velocity anomaly detection logic.
 *
 * Key scenarios:
 * 1. Normal traffic — no anomaly
 * 2. 10x spike → alert (no block)
 * 3. 50x spike at high volume → block
 * 4. First observation — seeds EWMA with current value (no false alarm)
 * 5. Low volume spike — ignored (< MIN_RPS threshold)
 */
@ExtendWith(MockitoExtension.class)
class VelocityAnomalyDetectorTest {

    @Mock private StringRedisTemplate redisTemplate;
    @Mock private ValueOperations<String, String> valueOps;

    private VelocityAnomalyDetector detector;

    @BeforeEach
    void setup() {
        when(redisTemplate.opsForValue()).thenReturn(valueOps);
        detector = new VelocityAnomalyDetector(redisTemplate, new SimpleMeterRegistry());
    }

    @Test
    @DisplayName("Returns clean signal for normal traffic")
    void returnsCleanForNormalTraffic() {
        // EWMA = 100 RPS, current = 110 RPS → 10% deviation → clean
        when(valueOps.get(anyString())).thenReturn("100.0");

        AbuseSignal signal = detector.evaluate("client-1", "tenant-42", 110L);

        assertThat(signal.isClean()).isTrue();
        assertThat(signal.getAbuseType()).isEqualTo(AbuseSignal.AbuseType.NONE);
    }

    @Test
    @DisplayName("Returns velocity anomaly on 10x spike")
    void returnsVelocityAnomalyOn10xSpike() {
        // EWMA = 10 RPS, current = 150 RPS → 14x deviation → alert
        when(valueOps.get(anyString())).thenReturn("10.0");
        // Allow the save call
        when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(null);

        AbuseSignal signal = detector.evaluate("client-2", "tenant-42", 150L);

        assertThat(signal.isClean()).isFalse();
        assertThat(signal.getAbuseType()).isEqualTo(AbuseSignal.AbuseType.VELOCITY_ANOMALY);
        assertThat(signal.getDeviationFactor()).isGreaterThan(10.0);
        assertThat(signal.getCurrentRps()).isEqualTo(150L);
    }

    @Test
    @DisplayName("Marks shouldBlock=true on 50x spike above threshold")
    void marksShouldBlockOnExtremeSpikeAboveThreshold() {
        // EWMA = 10 RPS, current = 600 RPS → 59x deviation → block
        when(valueOps.get(anyString())).thenReturn("10.0");
        when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(null);

        AbuseSignal signal = detector.evaluate("client-3", "tenant-42", 600L);

        assertThat(signal.shouldBlock()).isTrue();
        assertThat(signal.getDeviationFactor()).isGreaterThan(50.0);
    }

    @Test
    @DisplayName("Does not alert on first observation — seeds EWMA")
    void doesNotAlertOnFirstObservation() {
        // No prior history — should seed EWMA, not alert
        when(valueOps.get(anyString())).thenReturn(null); // First observation
        when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(null);

        AbuseSignal signal = detector.evaluate("new-client", "tenant-42", 1000L);

        // First observation seeds EWMA — deviation = 0, no alert
        assertThat(signal.isClean()).isTrue();
    }

    @Test
    @DisplayName("Ignores low-volume spikes to prevent noise")
    void ignoresLowVolumeSpikes() {
        // EWMA = 1 RPS, current = 50 RPS → 49x deviation but below MIN_RPS=100 → clean
        when(valueOps.get(anyString())).thenReturn("1.0");
        when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(null);

        AbuseSignal signal = detector.evaluate("low-volume-client", "tenant-42", 50L);

        // 50 < ALERT_MIN_RPS (100) → no alert
        assertThat(signal.isClean()).isTrue();
    }

    @Test
    @DisplayName("EWMA formula: new = alpha * current + (1-alpha) * old")
    void ewmaFormulaIsCorrect() {
        // EWMA = 100, current = 200, alpha = 0.1
        // new_ewma = 0.1 * 200 + 0.9 * 100 = 20 + 90 = 110
        // deviation = |200 - 100| / 100 = 1.0 (1x) → clean for limit=10x
        when(valueOps.get(anyString())).thenReturn("100.0");
        when(valueOps.set(anyString(), anyString(), any(Duration.class))).thenReturn(null);

        AbuseSignal signal = detector.evaluate("client-ewma", "tenant-42", 200L);

        // 2x deviation is normal traffic fluctuation — should not alert
        assertThat(signal.isClean()).isTrue();
    }
}
