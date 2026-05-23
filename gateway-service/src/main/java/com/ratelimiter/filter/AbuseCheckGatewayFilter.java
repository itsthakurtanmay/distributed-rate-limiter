package com.ratelimiter.filter;

import io.micrometer.core.instrument.MeterRegistry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.nio.charset.StandardCharsets;

/**
 * First filter in the gateway chain — blocks known abusers before they
 * reach rate limiting or upstream services.
 *
 * Order: HIGHEST_PRECEDENCE (runs before rate limit filter)
 * Fast path: Bloom filter check (~0.01ms) — Redis only on positive hits (~0.1% of traffic)
 *
 * Decision flow:
 *   1. Extract IP + User-Agent hash from request
 *   2. Check Bloom filter — negative = definitely clean, continue chain
 *   3. Positive = confirm with Redis
 *   4. Confirmed blocked → 403 Forbidden immediately
 *   5. False positive (Bloom says yes, Redis says no) → continue chain
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class AbuseCheckGatewayFilter implements GlobalFilter, Ordered {

    private final BloomFilterBlocklist bloomFilterBlocklist;
    private final MeterRegistry meterRegistry;

    // Runs BEFORE the rate limit filter
    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE + 1;
    }

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        String ip = extractClientIp(exchange);
        String userAgentHash = extractUserAgentHash(exchange);

        // Fast path: Bloom filter check — no Redis, no network, ~0.01ms
        if (!bloomFilterBlocklist.mightBeBlocked(ip) &&
                !bloomFilterBlocklist.mightBeBlocked(userAgentHash)) {
            meterRegistry.counter("abuse.check.result", "result", "bloom_clean").increment();
            return chain.filter(exchange);
        }

        // Bloom filter positive — confirm with Redis (happens for ~1% of clean IPs due to FPR)
        boolean ipBlocked = bloomFilterBlocklist.isDefinitelyBlocked(ip);
        boolean uaBlocked = bloomFilterBlocklist.isDefinitelyBlocked(userAgentHash);

        if (ipBlocked || uaBlocked) {
            String blockedBy = ipBlocked ? "ip" : "user_agent";
            log.warn("Blocked request: ip={} ua_hash={} blockedBy={} traceId={}",
                    ip, userAgentHash, blockedBy,
                    exchange.getRequest().getHeaders().getFirst("X-Request-ID"));

            meterRegistry.counter("abuse.check.result",
                    "result", "blocked",
                    "reason", blockedBy).increment();

            return writeBlockedResponse(exchange);
        }

        // Bloom filter false positive — Redis confirmed clean
        meterRegistry.counter("abuse.check.result", "result", "bloom_false_positive").increment();
        return chain.filter(exchange);
    }

    private Mono<Void> writeBlockedResponse(ServerWebExchange exchange) {
        exchange.getResponse().setStatusCode(HttpStatus.FORBIDDEN);
        exchange.getResponse().getHeaders().setContentType(MediaType.APPLICATION_JSON);

        byte[] body = """
                {"error":"forbidden","message":"Your IP has been blocked due to abuse detection.","code":403}
                """.getBytes(StandardCharsets.UTF_8);

        var buffer = exchange.getResponse().bufferFactory().wrap(body);
        return exchange.getResponse().writeWith(Mono.just(buffer));
    }

    private String extractClientIp(ServerWebExchange exchange) {
        // Check X-Forwarded-For first (load balancer sets this)
        String xff = exchange.getRequest().getHeaders().getFirst("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            return xff.split(",")[0].trim(); // First IP in chain = original client
        }
        var remoteAddr = exchange.getRequest().getRemoteAddress();
        return remoteAddr != null ? remoteAddr.getAddress().getHostAddress() : "unknown";
    }

    private String extractUserAgentHash(ServerWebExchange exchange) {
        String ua = exchange.getRequest().getHeaders().getFirst("User-Agent");
        if (ua == null || ua.isBlank()) return "unknown";
        try {
            var digest = java.security.MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(ua.getBytes(StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(hash).substring(0, 16);
        } catch (Exception e) {
            return "hash-error";
        }
    }
}
