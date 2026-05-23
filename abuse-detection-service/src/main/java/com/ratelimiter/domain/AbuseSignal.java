package com.ratelimiter.domain;

import lombok.Builder;
import lombok.Value;

import java.time.Instant;

/**
 * Abuse signal produced by the detection pipeline.
 * Published to the "abuse-signals" Kafka topic when abuse is detected.
 */
@Value
@Builder
public class AbuseSignal {

    String clientId;          // IP, user ID, or UA hash
    AbuseType abuseType;
    double deviationFactor;   // How far from EWMA baseline (e.g. 12.5x)
    long currentRps;
    double historicalEwma;
    String tenantId;
    String endpoint;
    Instant detectedAt;

    @Builder.Default
    boolean shouldBlock = false;

    public static AbuseSignal clean() {
        return AbuseSignal.builder()
                .abuseType(AbuseType.NONE)
                .shouldBlock(false)
                .detectedAt(Instant.now())
                .build();
    }

    public static AbuseSignal velocityAnomaly(String clientId, String tenantId,
                                               double deviation, long currentRps,
                                               double historicalEwma) {
        return AbuseSignal.builder()
                .clientId(clientId)
                .tenantId(tenantId)
                .abuseType(AbuseType.VELOCITY_ANOMALY)
                .deviationFactor(deviation)
                .currentRps(currentRps)
                .historicalEwma(historicalEwma)
                .detectedAt(Instant.now())
                // Only block on extreme deviation (50x) — alert on 10x
                .shouldBlock(deviation > 50.0 && currentRps > 500)
                .build();
    }

    public static AbuseSignal fingerprintMatch(String clientId, String tenantId) {
        return AbuseSignal.builder()
                .clientId(clientId)
                .tenantId(tenantId)
                .abuseType(AbuseType.KNOWN_FINGERPRINT)
                .detectedAt(Instant.now())
                .shouldBlock(true)
                .build();
    }

    public boolean isClean() {
        return abuseType == AbuseType.NONE;
    }

    public enum AbuseType {
        NONE,
        VELOCITY_ANOMALY,        // Sudden RPS spike vs EWMA baseline
        KNOWN_FINGERPRINT,       // Matches known-bad TLS JA3 / UA hash
        CREDENTIAL_STUFFING,     // High error rate on auth endpoints
        SCRAPING_PATTERN         // Sequential resource enumeration
    }
}
