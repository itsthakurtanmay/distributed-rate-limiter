package com.ratelimiter.client;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;
import reactor.core.publisher.Mono;

import java.time.Duration;
import java.util.Map;

/**
 * Reactive HTTP client for the Rate Limiter Service.
 * Called from the gateway filter chain on every inbound request.
 *
 * Timeout: 3ms hard limit — gateway total budget is 5ms,
 * leaving 2ms for upstream routing after this call.
 * On timeout: fail open (allow the request through).
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RateLimitServiceClient {

    private final WebClient.Builder webClientBuilder;

    @Value("${app.rate-limiter-service.url:http://rate-limiter-service:8081}")
    private String rateLimiterServiceUrl;

    private static final Duration TIMEOUT = Duration.ofMillis(3);

    public Mono<RateLimitResponse> check(RateLimitCheckRequest request) {
        return webClientBuilder.build()
                .post()
                .uri(rateLimiterServiceUrl + "/v1/check")
                .bodyValue(request)
                .retrieve()
                .toEntity(RateLimitResponse.class)
                .map(entity -> {
                    boolean allowed = entity.getStatusCode() != HttpStatus.TOO_MANY_REQUESTS;
                    RateLimitResponse body = entity.getBody();
                    // Extract X-RateLimit-* headers
                    Map<String, String> headers = Map.of(
                            "X-RateLimit-Limit", entity.getHeaders().getFirst("X-RateLimit-Limit") != null
                                    ? entity.getHeaders().getFirst("X-RateLimit-Limit") : "",
                            "X-RateLimit-Remaining", entity.getHeaders().getFirst("X-RateLimit-Remaining") != null
                                    ? entity.getHeaders().getFirst("X-RateLimit-Remaining") : "",
                            "X-RateLimit-Reset", entity.getHeaders().getFirst("X-RateLimit-Reset") != null
                                    ? entity.getHeaders().getFirst("X-RateLimit-Reset") : ""
                    );
                    return new RateLimitResponse(allowed,
                            body != null ? body.message() : null,
                            body != null ? body.retryAfterSeconds() : null,
                            headers);
                })
                .timeout(TIMEOUT)
                .onErrorReturn(ex -> {
                    log.warn("Rate limiter service timeout/error: {} — failing open", ex.getMessage());
                    return true;
                }, RateLimitResponse.allowedFallback());
    }

    // DTO records
    public record RateLimitCheckRequest(
            String region,
            String tenantId,
            String userId,
            String apiKey,
            String ipAddress,
            String endpoint,
            String userAgent,
            String traceId
    ) {}

    public record RateLimitResponse(
            boolean allowed,
            String message,
            Long retryAfterSeconds,
            Map<String, String> rateLimitHeaders
    ) {
        public static RateLimitResponse allowedFallback() {
            return new RateLimitResponse(true, null, null, Map.of());
        }
    }
}
