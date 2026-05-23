# Architecture — Distributed Rate Limiter + API Gateway + Abuse Detection

## System Overview

A production-grade distributed rate limiting system capable of processing **500K RPS** with **p99 decision latency < 2ms**, built on Redis Cluster, Kafka, and Spring Cloud Gateway.

## Services

| Service | Port | Responsibility |
|---------|------|---------------|
| `gateway-service` | 8080 | Request ingress, filter chain, Kafka producer |
| `rate-limiter-service` | 8081 | Rate limit decisions, Lua scripts, circuit breaker |
| `abuse-detection-service` | 8082 | Kafka consumer, EWMA, fingerprinting, blocklist |
| `config-service` | 8083 | etcd watcher, policy hot-reload, admin API |

## Request Flow (hot path)

```
Client Request
    │
    ▼
[AbuseCheckFilter]          ← Bloom filter check (~0.01ms), Redis only on positive
    │ blocked? → 403
    ▼
[RateLimitFilter]           ← Calls rate-limiter-service (3ms timeout, fail open)
    │ denied? → 429 + Retry-After
    │ allowed? → emit RateEvent to Kafka (fire-and-forget, ~0.1ms)
    ▼
Upstream service
```

## Off-Path (async)

```
Kafka "rate-events" topic
    │
    ▼
[AbuseDetectionConsumer]
    ├─ EWMA velocity check     ← Detects 10x+ spikes vs historical baseline
    ├─ Fingerprint check       ← UA hash + JA3 against known-bad set
    └─ Blocklist write         ← Redis SET + Bloom filter notification
```

## Sliding Window Algorithm

Two fixed-window counters weighted by elapsed position:

```
rate = prev_count × (1 - elapsed_ratio) + curr_count
elapsed_ratio = (now % window_secs) / window_secs
```

Error bounded to ~0.1% of window size (Cloudflare-proven approach).

## Redis Key Format

```
{tenantId}.rate:subjectType:subjectId:endpoint:windowTimestamp

Example:
{tenant-42}.rate:user:user-8819:POST_v1_search:1716000060
```

Hash tag `{tenantId}` ensures all tenant keys land on the same Redis cluster slot,
enabling multi-key Lua scripts in a single round-trip.

## Multi-Region Design (AP over CP)

Each region runs an independent Redis Cluster. No cross-region hot-path sync.

```
regional_limit = global_limit × regional_traffic_fraction × 1.2
```

The 1.2 safety factor means a client routing 100% traffic to one region
can exceed the global limit by at most 20%. This is an intentional
business decision: 20% overage << cost of cross-region latency.

## Failure Handling

| Failure | Detection | Response |
|---------|-----------|----------|
| Redis outage | Circuit breaker (5 fails / 10s) | Caffeine fallback at 150% limit |
| Redis partial (1 shard) | Key misses on that slot | Fallback for affected keys only |
| Kafka down | Producer timeout | Rate events dropped, rate limiting unaffected |
| Consumer lag | Lag metric > 100K | Degraded mode: skip EWMA, IP reputation only |
| etcd down | Connection error | Last-known policies cached in memory |
| Gateway crash | Service restart | Stateless — instant recovery, no state sync |

## Technology Decisions

- **Spring Cloud Gateway**: reactive filter chain, non-blocking I/O
- **Redis Cluster**: hash-slot sharding, Lua script atomicity
- **Resilience4j**: circuit breaker with sliding window failure tracking
- **Guava BloomFilter**: 12MB JVM heap eliminates 99.9% of blocklist Redis reads
- **Kafka KRaft**: no ZooKeeper dependency, 3-broker HA
- **etcd + Jetcd**: consistent config store with prefix watches for hot-reload
- **Micrometer + Prometheus + Grafana**: metrics pipeline
