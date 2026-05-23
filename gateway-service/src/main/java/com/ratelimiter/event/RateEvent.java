package com.ratelimiter.event;

import lombok.Builder;
import lombok.Value;

import java.time.Instant;

/**
 * Rate event emitted to Kafka's "rate-events" topic on every request.
 * Consumed asynchronously by the Abuse Detection Service.
 *
 * Fire-and-forget: gateway does NOT wait for Kafka ack on hot path.
 * Producer uses acks=1 (leader ack only) for throughput.
 *
 * Schema designed for EWMA velocity analysis and fingerprinting.
 */
@Value
@Builder
public class RateEvent {

    String traceId;
    String tenantId;
    String userId;
    String ipAddress;
    String ipSubnet;            // /24 for IPv4, /64 for IPv6
    String endpoint;
    String userAgent;
    String userAgentHash;       // SHA-256 of user-agent — for fingerprinting
    String ja3Fingerprint;      // TLS client hello fingerprint (if available from nginx)
    boolean rateLimited;        // was this request blocked?
    long requestTimestampMs;
    String region;

    @Builder.Default
    String schemaVersion = "v1";

    public static RateEvent from(String traceId, String tenantId, String userId,
                                  String ip, String endpoint, String userAgent,
                                  boolean rateLimited, String region) {
        return RateEvent.builder()
                .traceId(traceId)
                .tenantId(tenantId)
                .userId(userId)
                .ipAddress(ip)
                .ipSubnet(toSubnet(ip))
                .endpoint(endpoint)
                .userAgent(userAgent)
                .userAgentHash(hashUserAgent(userAgent))
                .rateLimited(rateLimited)
                .requestTimestampMs(Instant.now().toEpochMilli())
                .region(region)
                .build();
    }

    private static String toSubnet(String ip) {
        if (ip == null) return "unknown";
        if (ip.contains(":")) {
            String[] parts = ip.split(":");
            return parts.length >= 4
                    ? parts[0] + ":" + parts[1] + ":" + parts[2] + ":" + parts[3] + "::/64"
                    : ip;
        }
        String[] parts = ip.split("\\.");
        return parts.length == 4
                ? parts[0] + "." + parts[1] + "." + parts[2] + ".0/24"
                : ip;
    }

    private static String hashUserAgent(String ua) {
        if (ua == null) return "unknown";
        try {
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(ua.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(hash).substring(0, 16);
        } catch (Exception e) {
            return "hash-error";
        }
    }
}
