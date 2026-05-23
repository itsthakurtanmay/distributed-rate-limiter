package com.ratelimiter.domain;

import lombok.Builder;
import lombok.Value;

/**
 * Inbound rate limit check request from the API Gateway.
 * Contains all dimensions needed to evaluate IP, user, and tenant limits.
 */
@Value
@Builder
public class RateLimitRequest {

    String region;
    String tenantId;
    String userId;
    String apiKey;
    String ipAddress;
    String endpoint;        // e.g. "POST /v1/search"
    String userAgent;
    String traceId;

    public RateLimitKey toIpKey(long windowTimestamp) {
        return RateLimitKey.builder()
                .region(region)
                .tenantId(tenantId)
                .subjectId(normalizeIp(ipAddress))
                .subjectType(RateLimitKey.SubjectType.IP)
                .endpoint(endpoint)
                .windowTimestamp(windowTimestamp)
                .build();
    }

    public RateLimitKey toUserKey(long windowTimestamp) {
        String subject = (userId != null && !userId.isBlank()) ? userId : apiKey;
        return RateLimitKey.builder()
                .region(region)
                .tenantId(tenantId)
                .subjectId(subject)
                .subjectType(RateLimitKey.SubjectType.USER)
                .endpoint(endpoint)
                .windowTimestamp(windowTimestamp)
                .build();
    }

    public RateLimitKey toTenantKey(long windowTimestamp) {
        return RateLimitKey.builder()
                .region(region)
                .tenantId(tenantId)
                .subjectId(tenantId)
                .subjectType(RateLimitKey.SubjectType.TENANT)
                .endpoint(endpoint)
                .windowTimestamp(windowTimestamp)
                .build();
    }

    /** Truncate IPv6 to /64 and IPv4 to /24 to reduce cardinality */
    private String normalizeIp(String ip) {
        if (ip == null) return "unknown";
        if (ip.contains(":")) {
            // IPv6 — keep first 4 groups (/64 prefix)
            String[] parts = ip.split(":");
            if (parts.length >= 4) {
                return parts[0] + ":" + parts[1] + ":" + parts[2] + ":" + parts[3] + "::/64";
            }
        } else if (ip.contains(".")) {
            // IPv4 — keep first 3 octets (/24 subnet)
            String[] parts = ip.split("\\.");
            if (parts.length == 4) {
                return parts[0] + "." + parts[1] + "." + parts[2] + ".0/24";
            }
        }
        return ip;
    }
}
