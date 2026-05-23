package com.ratelimiter.service;

import com.ratelimiter.domain.RateLimitPolicy;
import com.ratelimiter.domain.RateLimitRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Resolves rate limit policies for incoming requests.
 *
 * Policies are cached in-memory after loading from etcd.
 * The EtcdConfigWatcher updates this cache on config changes — hot reload,
 * no service restart required, <5s propagation latency.
 *
 * Resolution priority (most specific wins):
 * 1. Tenant + endpoint specific  (e.g. tenant-42 POST /v1/search)
 * 2. Tenant default              (e.g. tenant-42 *)
 * 3. Endpoint default            (e.g. * POST /v1/search)
 * 4. Global default
 */
@Slf4j
@Service
public class PolicyResolver {

    // In-memory policy cache — updated by EtcdConfigWatcher via hot-reload
    private final ConcurrentHashMap<String, RateLimitPolicy> policyCache = new ConcurrentHashMap<>();

    // Global default — applied when no specific policy matches
    private volatile RateLimitPolicy globalDefault;

    public PolicyResolver() {
        this.globalDefault = buildGlobalDefault();
        loadDefaultPolicies();
    }

    /**
     * Resolve the most specific policy for the given request.
     */
    public RateLimitPolicy resolve(RateLimitRequest request) {
        // 1. Most specific: tenant + endpoint
        String tenantEndpointKey = policyKey(request.getTenantId(), request.getEndpoint());
        RateLimitPolicy policy = policyCache.get(tenantEndpointKey);
        if (policy != null) return policy;

        // 2. Tenant default
        String tenantKey = policyKey(request.getTenantId(), "*");
        policy = policyCache.get(tenantKey);
        if (policy != null) return policy;

        // 3. Endpoint default
        String endpointKey = policyKey("*", request.getEndpoint());
        policy = policyCache.get(endpointKey);
        if (policy != null) return policy;

        // 4. Global default
        return globalDefault;
    }

    /**
     * Update a policy — called by EtcdConfigWatcher on hot-reload.
     */
    public void update(String policyId, RateLimitPolicy policy) {
        policyCache.put(policyId, policy);
        log.info("Policy hot-reloaded: policyId={} limit={} window={}s",
                policyId, policy.getRequestsPerWindow(), policy.windowSeconds());
    }

    /**
     * Update the global default policy.
     */
    public void updateGlobalDefault(RateLimitPolicy policy) {
        this.globalDefault = policy;
        log.info("Global default policy updated: limit={} window={}s",
                policy.getRequestsPerWindow(), policy.windowSeconds());
    }

    public Map<String, RateLimitPolicy> getAllPolicies() {
        return Map.copyOf(policyCache);
    }

    private String policyKey(String tenantId, String endpoint) {
        return tenantId + ":" + endpoint;
    }

    private void loadDefaultPolicies() {
        // Load sensible defaults — in production these come from etcd
        // Standard API: 100 req/min per user
        policyCache.put("*:*", buildPolicy("global-default",
                100, 60, 3, 50, 100, 10000,
                RateLimitPolicy.AlgorithmType.SLIDING_WINDOW));

        // Search endpoints are more expensive — tighter limits
        policyCache.put("*:POST_v1_search", buildPolicy("search-default",
                30, 60, 2, 20, 30, 5000,
                RateLimitPolicy.AlgorithmType.SLIDING_WINDOW));

        // Upload endpoints: use token bucket for burst tolerance
        policyCache.put("*:POST_v1_upload", buildPolicy("upload-default",
                10, 60, 5, 5, 10, 1000,
                RateLimitPolicy.AlgorithmType.TOKEN_BUCKET));
    }

    private RateLimitPolicy buildGlobalDefault() {
        return buildPolicy("system-default", 100, 60, 3, 50, 100, 10000,
                RateLimitPolicy.AlgorithmType.SLIDING_WINDOW);
    }

    private RateLimitPolicy buildPolicy(String id, long reqPerWindow, long windowSecs,
                                         long burstMultiplier, long ipLimit,
                                         long userLimit, long tenantLimit,
                                         RateLimitPolicy.AlgorithmType algo) {
        return RateLimitPolicy.builder()
                .policyId(id)
                .requestsPerWindow(reqPerWindow)
                .window(Duration.ofSeconds(windowSecs))
                .burstMultiplier(burstMultiplier)
                .algorithmType(algo)
                .degradedMode(RateLimitPolicy.DegradedModePolicy.FAIL_OPEN)
                .ipLimitPerWindow(ipLimit)
                .userLimitPerWindow(userLimit)
                .tenantLimitPerWindow(tenantLimit)
                .build();
    }
}
