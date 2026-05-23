package com.ratelimiter.controller;

import com.ratelimiter.domain.RateLimitRequest;
import com.ratelimiter.service.PolicyResolver;
import com.ratelimiter.service.RateLimitDecisionService;
import com.ratelimiter.service.RateLimitDecisionService.RateLimitDecision;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Map;

/**
 * REST API exposed by the Rate Limiter Service.
 * Called by the API Gateway filter on every inbound request.
 *
 * POST /v1/check  — evaluate rate limit for a request
 * GET  /v1/policies — list all active policies (admin)
 */
@Slf4j
@RestController
@RequestMapping("/v1")
@RequiredArgsConstructor
public class RateLimitController {

    private final RateLimitDecisionService decisionService;
    private final PolicyResolver policyResolver;

    /**
     * Primary endpoint — called by the gateway filter on every request.
     * Returns 200 (allowed) or 429 (denied) with X-RateLimit-* headers.
     */
    @PostMapping("/check")
    public ResponseEntity<CheckResponse> check(@RequestBody CheckRequest checkRequest) {
        RateLimitRequest request = RateLimitRequest.builder()
                .region(checkRequest.region())
                .tenantId(checkRequest.tenantId())
                .userId(checkRequest.userId())
                .apiKey(checkRequest.apiKey())
                .ipAddress(checkRequest.ipAddress())
                .endpoint(checkRequest.endpoint())
                .userAgent(checkRequest.userAgent())
                .traceId(checkRequest.traceId())
                .build();

        RateLimitDecision decision = decisionService.evaluate(request);

        Map<String, String> headers = decision.limitingResult() != null
                ? decision.limitingResult().toHeaders()
                : Map.of();

        if (decision.allowed()) {
            return ResponseEntity.ok()
                    .headers(h -> headers.forEach(h::set))
                    .body(new CheckResponse(true, null, null));
        }

        long retryAfterSecs = decision.limitingResult().getRetryAfter() != null
                ? decision.limitingResult().getRetryAfter().getSeconds()
                : 60;

        return ResponseEntity.status(429)
                .headers(h -> headers.forEach(h::set))
                .body(new CheckResponse(false,
                        "Rate limit exceeded",
                        retryAfterSecs));
    }

    /**
     * Admin endpoint — list all active policies.
     */
    @GetMapping("/policies")
    public ResponseEntity<Map<String, ?>> getPolicies() {
        return ResponseEntity.ok(policyResolver.getAllPolicies());
    }

    // DTO records
    public record CheckRequest(
            String region,
            String tenantId,
            String userId,
            String apiKey,
            String ipAddress,
            String endpoint,
            String userAgent,
            String traceId
    ) {}

    public record CheckResponse(
            boolean allowed,
            String message,
            Long retryAfterSeconds
    ) {}
}
