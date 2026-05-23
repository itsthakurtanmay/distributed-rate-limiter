package com.ratelimiter.domain;

import lombok.Builder;
import lombok.Value;

/**
 * Immutable value object representing a unique rate limit key.
 * Used as the Redis key input — encodes all dimensions of the request.
 *
 * Redis key format: {tenantId}.rate:subjectType:subjectId:endpoint:windowTs
 * Hash tag {tenantId} ensures all keys for a tenant land on the same Redis slot,
 * enabling Lua scripts to read multiple counters in a single round-trip.
 */
@Value
@Builder
public class RateLimitKey {

    String region;
    String tenantId;
    String subjectId;       // userId, IP address, or API key
    SubjectType subjectType;
    String endpoint;
    long windowTimestamp;   // floor(currentEpochSeconds / windowSeconds) * windowSeconds

    /**
     * Generates the Redis key with hash tag for cluster slot co-location.
     * All keys for the same tenant land on the same shard.
     */
    public String toRedisKey() {
        return String.format("{%s}.rate:%s:%s:%s:%d",
                tenantId, subjectType.name().toLowerCase(),
                subjectId, sanitizeEndpoint(endpoint), windowTimestamp);
    }

    /**
     * Previous window key — needed for sliding window weighted calculation.
     * prev_count * (1 - elapsed_ratio) + curr_count
     */
    public String toPreviousWindowRedisKey(long windowSizeSeconds) {
        long prevWindowTs = windowTimestamp - windowSizeSeconds;
        return String.format("{%s}.rate:%s:%s:%s:%d",
                tenantId, subjectType.name().toLowerCase(),
                subjectId, sanitizeEndpoint(endpoint), prevWindowTs);
    }

    private String sanitizeEndpoint(String ep) {
        // Colons are Redis key separators — replace slashes and spaces
        return ep.replaceAll("[/\\s]", "_").replaceAll(":", "-");
    }

    public enum SubjectType {
        IP, USER, API_KEY, TENANT
    }
}
