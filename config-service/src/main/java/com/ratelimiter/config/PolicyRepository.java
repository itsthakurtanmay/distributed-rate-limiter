package com.ratelimiter.config;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Repository;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * In-memory policy repository updated by EtcdConfigWatcher.
 * Exposed via REST API for admin operations and inter-service polling.
 */
@Slf4j
@Repository
public class PolicyRepository {

    private final ConcurrentHashMap<String, EtcdConfigWatcher.PolicyDefinition> policies
            = new ConcurrentHashMap<>();

    public void update(String policyId, EtcdConfigWatcher.PolicyDefinition def) {
        policies.put(policyId, def);
    }

    public void remove(String policyId) {
        policies.remove(policyId);
    }

    public EtcdConfigWatcher.PolicyDefinition get(String policyId) {
        return policies.get(policyId);
    }

    public Map<String, EtcdConfigWatcher.PolicyDefinition> getAll() {
        return Map.copyOf(policies);
    }

    public int size() {
        return policies.size();
    }
}
