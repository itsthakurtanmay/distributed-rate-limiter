package com.ratelimiter.controller;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ratelimiter.config.EtcdConfigWatcher;
import com.ratelimiter.config.PolicyRepository;
import io.etcd.jetcd.ByteSequence;
import io.etcd.jetcd.Client;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.nio.charset.StandardCharsets;
import java.util.Map;

/**
 * Admin REST API for policy management.
 *
 * PUT  /v1/policies/{policyId}   — create or update a policy in etcd
 * GET  /v1/policies              — list all active policies
 * GET  /v1/policies/{policyId}   — get a specific policy
 * DELETE /v1/policies/{policyId} — remove a policy
 *
 * Changes are written to etcd and propagated to all service instances
 * via the EtcdConfigWatcher within <5 seconds.
 */
@Slf4j
@RestController
@RequestMapping("/v1/policies")
@RequiredArgsConstructor
public class PolicyController {

    private static final String RATE_LIMITS_PREFIX = "/rate-limits/";

    private final PolicyRepository policyRepository;
    private final Client etcdClient;
    private final ObjectMapper objectMapper;

    @GetMapping
    public ResponseEntity<Map<String, ?>> getAllPolicies() {
        return ResponseEntity.ok(policyRepository.getAll());
    }

    @GetMapping("/{policyId}")
    public ResponseEntity<?> getPolicy(@PathVariable String policyId) {
        var policy = policyRepository.get(policyId);
        if (policy == null) return ResponseEntity.notFound().build();
        return ResponseEntity.ok(policy);
    }

    @PutMapping("/{policyId}")
    public ResponseEntity<?> upsertPolicy(
            @PathVariable String policyId,
            @RequestBody EtcdConfigWatcher.PolicyDefinition definition) {
        try {
            String json = objectMapper.writeValueAsString(definition);
            ByteSequence key = ByteSequence.from(RATE_LIMITS_PREFIX + policyId, StandardCharsets.UTF_8);
            ByteSequence value = ByteSequence.from(json, StandardCharsets.UTF_8);

            etcdClient.getKVClient().put(key, value).get();

            log.info("Policy written to etcd: policyId={}", policyId);
            return ResponseEntity.ok(Map.of(
                    "status", "written",
                    "policyId", policyId,
                    "propagationNote", "Changes will propagate to all instances within 5 seconds"
            ));
        } catch (Exception e) {
            log.error("Failed to write policy to etcd: {}", e.getMessage());
            return ResponseEntity.internalServerError()
                    .body(Map.of("error", "Failed to write policy: " + e.getMessage()));
        }
    }

    @DeleteMapping("/{policyId}")
    public ResponseEntity<?> deletePolicy(@PathVariable String policyId) {
        try {
            ByteSequence key = ByteSequence.from(RATE_LIMITS_PREFIX + policyId, StandardCharsets.UTF_8);
            etcdClient.getKVClient().delete(key).get();

            log.info("Policy deleted from etcd: policyId={}", policyId);
            return ResponseEntity.ok(Map.of("status", "deleted", "policyId", policyId));
        } catch (Exception e) {
            return ResponseEntity.internalServerError()
                    .body(Map.of("error", "Failed to delete policy: " + e.getMessage()));
        }
    }
}
