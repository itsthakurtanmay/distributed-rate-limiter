package com.ratelimiter.filter;

import com.ratelimiter.client.RateLimitServiceClient;
import com.ratelimiter.event.RateEvent;
import com.ratelimiter.event.RateEventProducer;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

/**
 * Core rate limiting gateway filter.
 *
 * Runs AFTER AbuseCheckGatewayFilter (order = HIGHEST_PRECEDENCE + 2).
 *
 * Per-request flow:
 *   1. Extract request context (tenant, user, IP, endpoint)
 *   2. Inject/propagate X-Request-ID trace ID
 *   3. Call Rate Limiter Service (3ms timeout, fail open on error)
 *   4. If denied: return 429 with Retry-After header
 *   5. If allowed: emit RateEvent to Kafka (fire-and-forget) + continue chain
 *
 * Structured log emitted for every request — enables trace-based debugging.
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RateLimitGatewayFilter implements GlobalFilter, Ordered {

    private final RateLimitServiceClient rateLimitClient;
    private final RateEventProducer rateEventProducer;
    private final MeterRegistry meterRegistry;

    @Value("${app.region:us-east-1}")
    private String region;

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 2;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        long startNanos = System.nanoTime();

        // Extract request context
        String traceId = getOrCreateTraceId(exchange);
        String tenantId = extractTenantId(exchange);
        String userId = extractUserId(exchange);
        String apiKey = extractApiKey(exchange);
        String ip = extractClientIp(exchange);
        String endpoint = buildEndpointKey(exchange);
        String userAgent = exchange.getRequest().getHeaders().getFirst("User-Agent");

        // Inject trace ID into downstream request
        ServerWebExchange mutatedExchange = exchange.mutate()
                .request(r -> r.header("X-Request-ID", traceId))
                .build();

        var checkRequest = new RateLimitServiceClient.RateLimitCheckRequest(
                region, tenantId, userId, apiKey, ip, endpoint, userAgent, traceId);

        return rateLimitClient.check(checkRequest)
                .flatMap(response -> {
                    long latencyNanos = System.nanoTime() - startNanos;

                    // Always emit rate event to Kafka — fire and forget
                    rateEventProducer.emit(RateEvent.from(
                            traceId, tenantId, userId, ip, endpoint,
                            userAgent, !response.allowed(), region));

                    // Structured request log
                    logRequest(traceId, tenantId, userId, ip, endpoint,
                            response.allowed(), latencyNanos);

                    if (!response.allowed()) {
                        meterRegistry.counter("gateway.requests.rate_limited",
                                "tenant", tenantId, "endpoint", endpoint).increment();
                        return writeRateLimitedResponse(mutatedExchange, response);
                    }

                    // Add X-RateLimit-* headers to upstream response
                    return chain.filter(mutatedExchange)
                            .doOnSuccess(v -> {
                                response.rateLimitHeaders().forEach(
                                        (k, v2) -> mutatedExchange.getResponse().getHeaders().set(k, v2));
                            });
                })
                .onErrorResume(ex -> {
                    // Rate limiter service unreachable — fail open
                    log.error("Rate limiter unreachable, failing open: traceId={} error={}",
                            traceId, ex.getMessage());
                    meterRegistry.counter("gateway.rate_limiter.errors").increment();
                    return chain.filter(mutatedExchange);
                });
    }

    private Mono<Void> writeRateLimitedResponse(ServerWebExchange exchange,
                                                  RateLimitServiceClient.RateLimitResponse response) {
        exchange.getResponse().setStatusCode(HttpStatus.TOO_MANY_REQUESTS);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);

        if (response.retryAfterSeconds() != null) {
            exchange.getResponse().getHeaders()
                    .set("Retry-After", String.valueOf(response.retryAfterSeconds()));
        }
        response.rateLimitHeaders().forEach(
                (k, v) -> exchange.getResponse().getHeaders().set(k, v));

        String body = String.format(
                """
                {"error":"rate_limit_exceeded","message":"Too many requests. Retry after %d seconds.","retryAfterSeconds":%d}
                """,
                response.retryAfterSeconds() != null ? response.retryAfterSeconds() : 60,
                response.retryAfterSeconds() != null ? response.retryAfterSeconds() : 60
        );

        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        var buffer = exchange.getResponse().bufferFactory().wrap(bytes);
        return exchange.getResponse().writeWith(Mono.just(buffer));
    }

    private void logRequest(String traceId, String tenantId, String userId,
                             String ip, String endpoint, boolean allowed, long latencyNanos) {
        log.info("trace_id={} tenant_id={} user_id={} ip={} endpoint={} decision={} latency_ns={}",
                traceId, tenantId, userId, ip, endpoint,
                allowed ? "ALLOW" : "DENY", latencyNanos);
    }

    private String getOrCreateTraceId(ServerWebExchange exchange) {
        String existing = exchange.getRequest().getHeaders().getFirst("X-Request-ID");
        return (existing != null && !existing.isBlank()) ? existing : UUID.randomUUID().toString();
    }

    private String extractTenantId(ServerWebExchange exchange) {
        // Priority: X-Tenant-ID header > subdomain > path prefix > "default"
        String fromHeader = exchange.getRequest().getHeaders().getFirst("X-Tenant-ID");
        if (fromHeader != null && !fromHeader.isBlank()) return fromHeader;

        String host = exchange.getRequest().getURI().getHost();
        if (host != null && host.contains(".")) {
            String subdomain = host.split("\\.")[0];
            if (!subdomain.equals("www") && !subdomain.equals("api")) return subdomain;
        }
        return "default";
    }

    private String extractUserId(ServerWebExchange exchange) {
        // Set by upstream auth middleware via X-User-ID header
        String userId = exchange.getRequest().getHeaders().getFirst("X-User-ID");
        return (userId != null && !userId.isBlank()) ? userId : "anonymous";
    }

    private String extractApiKey(ServerWebExchange exchange) {
        String authHeader = exchange.getRequest().getHeaders().getFirst("Authorization");
        if (authHeader != null && authHeader.startsWith("Bearer ")) {
            String token = authHeader.substring(7);
            // Use first 16 chars as key identifier (not the full token for security)
            return token.length() > 16 ? token.substring(0, 16) : token;
        }
        String apiKey = exchange.getRequest().getHeaders().getFirst("X-API-Key");
        return (apiKey != null && !apiKey.isBlank()) ? apiKey : "no-key";
    }

    private String extractClientIp(ServerWebExchange exchange) {
        String xff = exchange.getRequest().getHeaders().getFirst("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) return xff.split(",")[0].trim();
        var remoteAddr = exchange.getRequest().getRemoteAddress();
        return remoteAddr != null ? remoteAddr.getAddress().getHostAddress() : "unknown";
    }

    private String buildEndpointKey(ServerWebExchange exchange) {
        String method = exchange.getRequest().getMethod().name();
        String path = exchange.getRequest().getPath().value();
        // Normalize path — strip IDs to reduce cardinality
        // e.g. /v1/users/12345/posts → /v1/users/{id}/posts
        String normalized = path.replaceAll("/[0-9a-f]{8}-[0-9a-f-]{27}", "/{uuid}")
                .replaceAll("/\\d+", "/{id}");
        return method + " " + normalized;
    }
}
