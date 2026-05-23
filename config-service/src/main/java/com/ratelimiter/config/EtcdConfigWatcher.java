package com.ratelimiter.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.etcd.jetcd.ByteSequence;
import io.etcd.jetcd.Client;
import io.etcd.jetcd.Watch;
import io.etcd.jetcd.options.GetOption;
import io.etcd.jetcd.options.WatchOption;
import io.etcd.jetcd.watch.WatchEvent;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Watches etcd for rate limit policy changes.
 *
 * Hot-reload design:
 *   - On startup: loads all policies under /rate-limits/ prefix
 *   - Registers a prefix watch — notified on any PUT/DELETE under /rate-limits/
 *   - On change: updates in-memory policy cache immediately (<5s propagation)
 *   - If etcd is down after startup: continues with last-known policies
 *   - If etcd is down at startup: uses hardcoded defaults from PolicyResolver
 *
 * etcd key format: /rate-limits/{tenantId}:{endpoint}
 *   e.g. /rate-limits/tenant-42:POST /v1/search
 *        /rate-limits/*:*   (global default)
 *
 * Value format: JSON PolicyDefinition
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class EtcdConfigWatcher {

    private static final String RATE_LIMITS_PREFIX = "/rate-limits/";

    private final Client etcdClient;
    private final ObjectMapper objectMapper;
    private final PolicyRepository policyRepository;

    private Watch.Watcher watcher;

    @PostConstruct
    public void startWatch() {
        // Load all existing policies on startup
        loadAllPolicies();

        // Register prefix watch for real-time updates
        ByteSequence prefix = ByteSequence.from(RATE_LIMITS_PREFIX, StandardCharsets.UTF_8);
        WatchOption watchOption = WatchOption.newBuilder()
                .isPrefix(true)
                .build();

        watcher = etcdClient.getWatchClient().watch(prefix, watchOption, response -> {
            for (WatchEvent event : response.getEvents()) {
                String key = event.getKeyValue().getKey().toString(StandardCharsets.UTF_8);
                String policyId = key.substring(RATE_LIMITS_PREFIX.length());

                if (event.getEventType() == WatchEvent.EventType.PUT) {
                    String value = event.getKeyValue().getValue().toString(StandardCharsets.UTF_8);
                    handlePolicyUpdate(policyId, value);
                } else if (event.getEventType() == WatchEvent.EventType.DELETE) {
                    policyRepository.remove(policyId);
                    log.info("Policy deleted: policyId={}", policyId);
                }
            }
        });

        log.info("etcd watcher started on prefix={}", RATE_LIMITS_PREFIX);
    }

    private void loadAllPolicies() {
        try {
            ByteSequence prefix = ByteSequence.from(RATE_LIMITS_PREFIX, StandardCharsets.UTF_8);
            GetOption getOption = GetOption.newBuilder().isPrefix(true).build();

            var response = etcdClient.getKVClient()
                    .get(prefix, getOption)
                    .get(java.util.concurrent.TimeUnit.SECONDS.toMillis(5),
                            java.util.concurrent.TimeUnit.MILLISECONDS);

            int loaded = 0;
            for (var kv : response.getKvs()) {
                String key = kv.getKey().toString(StandardCharsets.UTF_8);
                String policyId = key.substring(RATE_LIMITS_PREFIX.length());
                String value = kv.getValue().toString(StandardCharsets.UTF_8);
                handlePolicyUpdate(policyId, value);
                loaded++;
            }

            log.info("Loaded {} policies from etcd on startup", loaded);

        } catch (Exception e) {
            log.warn("Failed to load policies from etcd on startup — using defaults. Error: {}",
                    e.getMessage());
        }
    }

    private void handlePolicyUpdate(String policyId, String jsonValue) {
        try {
            PolicyDefinition def = objectMapper.readValue(jsonValue, PolicyDefinition.class);
            policyRepository.update(policyId, def);
            log.info("Policy hot-reloaded via etcd: policyId={} limit={} windowSecs={}",
                    policyId, def.requestsPerWindow(), def.windowSeconds());
        } catch (Exception e) {
            log.error("Failed to parse policy from etcd: policyId={} error={}", policyId, e.getMessage());
        }
    }

    @PreDestroy
    public void stopWatch() {
        if (watcher != null) {
            watcher.close();
            log.info("etcd watcher closed");
        }
    }

    /** JSON-serializable policy definition stored in etcd */
    public record PolicyDefinition(
            long requestsPerWindow,
            long windowSeconds,
            long burstMultiplier,
            String algorithmType,
            long ipLimitPerWindow,
            long userLimitPerWindow,
            long tenantLimitPerWindow
    ) {}
}
