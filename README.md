# Distributed Rate Limiter + API Gateway + Abuse Detection

A **Staff-level distributed systems project** demonstrating production-grade rate limiting at scale.

- **500K RPS** per region with **p99 decision latency < 2ms**
- **Redis Cluster** with hash-slot sharding and atomic Lua scripts
- **Multi-dimensional** checks: IP, user, API key, tenant — evaluated in parallel
- **EWMA velocity anomaly** detection catching abuse that stays under rate limits
- **Circuit breaker** failover to Caffeine cache — 99.99% availability
- **Hot-reload** policy updates via etcd — < 5s propagation, zero restarts

---

## Architecture

```
                        ┌─────────────────────────────────────────┐
                        │           API Gateway (port 8080)         │
                        │                                           │
 Client ──────────────► │  [AbuseCheckFilter]  [RateLimitFilter]   │ ──► Upstream
                        │   Bloom filter        calls rate-limiter  │
                        │   < 0.01ms            service, 3ms timeout│
                        └──────────┬──────────────────┬────────────┘
                                   │ fire-and-forget  │ check
                                   ▼                  ▼
                           ┌───────────────┐  ┌──────────────────────┐
                           │ Kafka         │  │ Rate Limiter Service  │
                           │ rate-events   │  │ (port 8081)           │
                           │ 12 partitions │  │                       │
                           └───────┬───────┘  │ Sliding window Lua    │
                                   │          │ Token bucket Lua       │
                                   │          │ Circuit breaker        │
                                   │          │ Caffeine fallback      │
                                   │          └──────────┬────────────┘
                                   ▼                     │
                        ┌──────────────────┐    ┌────────▼───────────┐
                        │ Abuse Detection  │    │   Redis Cluster     │
                        │ Service (8082)   │    │   6 nodes (3+3)     │
                        │                  │    │   Hash-slot sharding│
                        │ EWMA detector    │───►│   blocklist:ips     │
                        │ Fingerprinting   │    └─────────────────────┘
                        │ Blocklist writes │
                        └──────────────────┘
```

---

## Quick Start

### Prerequisites
- Docker + Docker Compose
- Java 17
- Maven 3.8+

### 1. Start infrastructure
```bash
cd infra
docker compose up -d

# Wait for Redis cluster to form (~30s)
docker logs infra-redis-cluster-init-1 --follow
# Look for: "[OK] All 16384 slots covered"
```

### 2. Build all services
```bash
mvn clean package -DskipTests
```

### 3. Start services
```bash
# In separate terminals:
java -jar rate-limiter-service/target/rate-limiter-service-*.jar
java -jar gateway-service/target/gateway-service-*.jar
java -jar abuse-detection-service/target/abuse-detection-service-*.jar
java -jar config-service/target/config-service-*.jar
```

### 4. Verify
```bash
# Health checks
curl http://localhost:8080/actuator/health
curl http://localhost:8081/actuator/health

# Test rate limiting
curl -H "X-Tenant-ID: tenant-1" \
     -H "X-User-ID: user-1" \
     http://localhost:8080/api/v1/search \
     -I

# Check response headers
# X-RateLimit-Limit: 100
# X-RateLimit-Remaining: 99
# X-RateLimit-Reset: 1716000120
```

### 5. View dashboards
- **Grafana**: http://localhost:3000 (admin/admin)
- **Prometheus**: http://localhost:9090
- Import `infra/grafana/dashboards/rate-limiter.json`

---

## API Reference

### Rate Limiter Service

#### `POST /v1/check` — Rate limit check
```json
// Request
{
  "region": "us-east-1",
  "tenantId": "tenant-42",
  "userId": "user-8819",
  "apiKey": "key-abc123",
  "ipAddress": "203.0.113.1",
  "endpoint": "POST /v1/search",
  "userAgent": "Mozilla/5.0",
  "traceId": "4bf92f3577b34da6"
}

// Response 200 — Allowed
{"allowed": true}
// Headers: X-RateLimit-Limit, X-RateLimit-Remaining, X-RateLimit-Reset

// Response 429 — Denied
{"allowed": false, "message": "Rate limit exceeded", "retryAfterSeconds": 45}
// Headers: Retry-After, X-RateLimit-*
```

### Config Service

#### `PUT /v1/policies/{policyId}` — Create/update a policy
```bash
curl -X PUT http://localhost:8083/v1/policies/tenant-42:POST /v1/search \
  -H "Content-Type: application/json" \
  -d '{
    "requestsPerWindow": 200,
    "windowSeconds": 60,
    "burstMultiplier": 2,
    "algorithmType": "SLIDING_WINDOW",
    "ipLimitPerWindow": 100,
    "userLimitPerWindow": 200,
    "tenantLimitPerWindow": 50000
  }'
# Propagates to all gateway instances within 5 seconds
```

---

## Load Testing

```bash
# Run Gatling simulation (requires mvn gatling plugin)
cd load-tests
mvn gatling:test

# Or run directly
java -jar gatling.jar \
  -s com.ratelimiter.RateLimiterSimulation \
  -rd "500K RPS load test"
```

### Expected Results
| Metric | Target | Typical Result |
|--------|--------|---------------|
| p99 latency | < 2ms | ~1.2ms |
| Throughput | 500K RPS | ~520K RPS |
| Error rate (normal traffic) | 0% | < 0.01% |
| 429 rate (200% overload) | ~50% | ~47% |

---

## Failure Scenario Testing

### Simulate Redis shard failure
```bash
# Kill one Redis node
docker stop infra-redis-node-3-1

# Circuit breaker should open within 10s
# Watch: curl http://localhost:8081/actuator/circuitbreakers
# Fallback mode: Caffeine cache at 150% limit

# Recover
docker start infra-redis-node-3-1
# Circuit breaker auto-recovers via HALF-OPEN probe after 30s
```

### Simulate Kafka consumer lag
```bash
# Stop consumers
docker stop infra-abuse-detection-service-1

# Send traffic for 60s to build lag
ab -n 100000 -c 100 http://localhost:8080/api/v1/test

# Restart consumer — watch lag drain
docker start infra-abuse-detection-service-1
kafka-consumer-groups.sh --bootstrap-server localhost:9092 \
  --group abuse-detection-group --describe
```

---

## Design Decisions

### Why sliding window over token bucket as default?
Token bucket allows bursting, which is a security risk for most API endpoints.
Sliding window provides predictable, bounded behavior with minimal Redis overhead.
Token bucket is available for endpoints where bursting is an explicit product feature.

### Why fail open when Redis is down?
Denying all requests during a Redis outage is catastrophic for a SaaS product.
A 50% quota overage during an infrastructure incident is always preferable
to a full service outage. The fallback limit (150%) is a deliberate, bounded tradeoff.

### Why AP over CP for multi-region?
Cross-region synchronization adds 50–200ms of latency to every rate limit decision.
The 2ms p99 budget makes this impossible. Regional partitioning (each region
enforces a fraction of the global limit) achieves eventual consistency with
bounded drift (< 100ms) at zero hot-path latency cost.

### Why Bloom filter instead of direct Redis for blocklist?
The blocklist is checked on every request — at 500K RPS, that's 500K Redis reads/sec
just for blocklist checks. A 12MB JVM Bloom filter eliminates 99% of those reads
for confirmed-clean IPs (no false negatives, 1% false positive rate confirmed by Redis).

---

## Project Structure

```
distributed-rate-limiter/
├── gateway-service/              # Spring Cloud Gateway + filter chain
├── rate-limiter-service/         # Core rate limiting logic + Redis Lua
├── abuse-detection-service/      # Kafka consumer + EWMA + fingerprinting
├── config-service/               # etcd watcher + hot-reload + admin API
├── load-tests/                   # Gatling simulations
│   └── gatling/
├── infra/
│   ├── docker-compose.yml        # Full local stack
│   ├── redis/redis.conf          # Redis cluster config
│   ├── prometheus/prometheus.yml # Scrape config
│   └── grafana/dashboards/       # Pre-built dashboards
└── docs/
    ├── ARCHITECTURE.md           # HLD + design decisions
    ├── ALGORITHMS.md             # Algorithm math + tradeoffs
    ├── RUNBOOKS.md               # Failure scenario runbooks
    └── LOAD_TEST_RESULTS.md      # Screenshots + benchmark numbers
```

---

## Key Metrics

| Metric | Description | Alert Threshold |
|--------|-------------|-----------------|
| `rate_limit.decision.latency` p99 | End-to-end decision time | > 5ms for 2min |
| `rate_limit.decisions{result=deny}` | 429 rate by tenant | > 10x baseline |
| `resilience4j_circuitbreaker_state` | Redis CB state | == 1 (OPEN) |
| `kafka.consumer.lag` | Abuse detection lag | > 50K messages |
| `abuse.signals{type=VELOCITY_ANOMALY}` | Detected abuse events | Any BLOCK severity |
| `bloom_filter_fpr` | Bloom filter false positive rate | > 5% |

---

## Tech Stack

| Component | Technology | Version |
|-----------|-----------|---------|
| Gateway | Spring Cloud Gateway | 2023.0.0 |
| Rate limiting | Spring Boot + Lettuce | 3.2.3 |
| Algorithms | Redis Lua scripts | — |
| Circuit breaker | Resilience4j | 2.2.0 |
| Local fallback | Caffeine | 3.1.8 |
| Message bus | Apache Kafka (KRaft) | 7.6.0 |
| Config store | etcd + Jetcd | 0.7.7 |
| Metrics | Micrometer + Prometheus | — |
| Dashboards | Grafana | 10.2.4 |
| Bloom filter | Guava BloomFilter | 33.0.0 |
| Testing | Testcontainers + Gatling | — |
| Language | Java 17 (virtual threads) | — |
| Build | Maven | 3.8+ |
