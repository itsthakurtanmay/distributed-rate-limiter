# Runbooks — Distributed Rate Limiter

## RB-001: Redis Circuit Breaker Open

**Alert:** `circuit_breaker_state{name="redis-rate-limiter"} == 1`
**Severity:** P1 — Page on-call immediately

### Symptoms
- `rate_limit.decision.latency` p99 spikes
- `rate_limit.decisions` metric shows `fallback=true` increasing
- Gateway logs: `"Circuit breaker open or Redis error for key=..., using fallback"`

### Impact
- Rate limiting still functioning via Caffeine fallback at **150% of normal limit**
- Abuse detection Bloom filter still active (no Redis needed)
- Some clients may exceed normal quotas by up to 50% — **intentional, bounded**

### Diagnosis Steps
```bash
# 1. Check Redis cluster health
redis-cli -h redis-node-1 -p 7001 cluster info | grep cluster_state

# 2. Check which shard is failing
redis-cli -h redis-node-1 -p 7001 cluster nodes | grep fail

# 3. Check connection errors in service logs
kubectl logs -l app=rate-limiter-service | grep "RedisConnectionFailure"

# 4. Check circuit breaker metrics in Grafana
# Panel: "Circuit Breaker State" — should show OPEN (1)
```

### Resolution
```bash
# Option A: Shard is reachable but slow — restart the problematic node
docker restart redis-node-X

# Option B: Shard is down — promote replica
redis-cli -h redis-node-1 -p 7001 cluster failover

# Option C: Full cluster recovery
cd infra && docker compose up -d redis-node-X
# Wait for cluster to re-form, then verify:
redis-cli -h redis-node-1 -p 7001 cluster info | grep cluster_state
# Should return: cluster_state:ok
```

### Circuit Breaker Recovery
The circuit breaker will automatically transition OPEN → HALF-OPEN after 30s.
One probe request is sent — if successful, transitions to CLOSED automatically.
Monitor: `circuit_breaker_state` should return to 0.

---

## RB-002: Kafka Consumer Lag — Abuse Detection Degraded

**Alert:** `kafka_consumer_group_lag{topic="rate-events"} > 50000`
**Severity:** P2 — Investigate within 30 minutes

### Symptoms
- Kafka consumer lag metric climbing on `rate-events` topic
- Abuse detection signals may be delayed by lag / processing time
- Blocklist not being updated for new abusers

### Impact at Different Thresholds
| Lag | Impact | Action |
|-----|--------|--------|
| 10K | Warning — monitor | Alert on-call |
| 50K | Detection delayed ~30s | Investigate immediately |
| 100K | Degraded mode activates | EWMA + fingerprint skipped |

### Diagnosis Steps
```bash
# Check consumer group lag
kafka-consumer-groups.sh --bootstrap-server kafka-1:9092 \
  --group abuse-detection-group --describe

# Check consumer instance count (should be 3+ for partition count 12)
kubectl get pods -l app=abuse-detection-service

# Check for processing errors
kubectl logs -l app=abuse-detection-service | grep "ERROR"

# Check Kafka broker health
kafka-broker-api-versions.sh --bootstrap-server kafka-1:9092
```

### Resolution
```bash
# Option A: Scale up abuse detection consumers
kubectl scale deployment abuse-detection-service --replicas=6

# Option B: Consumer is crashing — check for poison pill messages
kafka-console-consumer.sh --bootstrap-server kafka-1:9092 \
  --topic rate-events --from-beginning --max-messages 10

# Option C: Kafka broker issue — check broker logs
kubectl logs kafka-1 | tail -100

# Option D: Lag is from a traffic spike — wait and monitor
# Degraded mode is self-healing once lag drops below 100K
```

---

## RB-003: High 429 Rate for a Tenant

**Alert:** `rate(rate_limit_decisions_total{result="deny", tenant="X"}[5m]) > 10x_baseline`
**Severity:** P2 if unexpected, P3 if expected (known attack)

### Could Be:
1. **Legitimate traffic spike** (product launch, marketing campaign)
2. **Config bug** — limit set too low by mistake
3. **Real attack** — DDoS or scraping
4. **Client bug** — retry loop without backoff

### Diagnosis Steps
```bash
# 1. Check the policy for this tenant
curl http://config-service:8083/v1/policies/tenant-X:*

# 2. Check if abuse detection has flagged the client
redis-cli smembers blocklist:ips | head -20

# 3. Check what endpoint is being hit
# Grafana: filter rate_limit.decisions by tenant + endpoint

# 4. Look at client IP distribution — is it one IP or many?
kubectl logs -l app=gateway-service | grep "tenant_id=X" | \
  awk '{print $5}' | sort | uniq -c | sort -rn | head -20
```

### Resolution
```bash
# If config bug — increase limit immediately via etcd
curl -X PUT http://config-service:8083/v1/policies/tenant-X:* \
  -H "Content-Type: application/json" \
  -d '{"requestsPerWindow": 1000, "windowSeconds": 60, ...}'
# Propagates to all gateway instances within 5 seconds

# If real attack — block the attacking IP manually
redis-cli sadd blocklist:ips "attacker-ip"
redis-cli set "blocklist:ip:ttl:attacker-ip" "blocked" EX 86400

# If client bug — contact the tenant with the trace IDs
# Find trace IDs from gateway logs: grep "tenant_id=X" | grep "decision=DENY"
```

---

## RB-004: p99 Decision Latency > 5ms

**Alert:** `histogram_quantile(0.99, ...) > 0.005` for 2+ consecutive minutes
**Severity:** P1 — Gateway SLA breach

### Diagnosis Steps
```bash
# 1. Check Redis latency
redis-cli -h redis-node-1 -p 7001 latency latest

# 2. Check if fallback is being used (Redis slow, not down)
# Grafana: "Fallback Usage Rate" panel

# 3. Check rate limiter service latency breakdown
# rate_limit.decision.latency{path="redis"} vs {path="local"}

# 4. Check Redis slowlog
redis-cli -h redis-node-1 -p 7001 slowlog get 10

# 5. Check JVM GC pauses in rate-limiter-service
kubectl logs -l app=rate-limiter-service | grep "GC"
```

### Common Causes
| Cause | Indicator | Fix |
|-------|-----------|-----|
| Redis memory pressure | `redis.hit_rate < 95%` | Increase maxmemory or evict stale keys |
| Network congestion | Redis latency > 1ms | Check network between gateway and Redis |
| GC pause | JVM GC logs | Tune heap, consider G1GC settings |
| Redis cluster rebalancing | `cluster_state: rebalancing` | Wait for rebalance to complete |

---

## RB-005: etcd Config Store Down

**Alert:** `up{job="config-service"} == 0` or config service error logs
**Severity:** P2

### Impact
- **Rate limiting continues** with last-known cached policies
- Policy hot-reload is unavailable — no config changes can propagate
- Cache TTL: 5 minutes before stale-policy alert fires

### Resolution
```bash
# Check etcd health
etcdctl --endpoints=http://etcd:2379 endpoint health

# Restart etcd if unhealthy
docker restart etcd

# Verify config service reconnects
kubectl logs -l app=config-service | grep "etcd watcher started"

# If etcd data is corrupted — restore from backup
docker run -v etcd_data:/etcd-data quay.io/coreos/etcd:v3.5.11 \
  etcdctl snapshot restore /backup/etcd-snapshot.db --data-dir /etcd-data
```

---

## RB-006: Bloom Filter False Positive Rate > 5%

**Alert:** `bloom_filter_fpr > 0.05`
**Severity:** P2 — Legitimate users being checked against Redis unnecessarily

### What This Means
The Bloom filter is designed for 1% FPR with 10M entries.
If FPR > 5%, the blocklist has grown beyond 10M entries or the filter wasn't rebuilt.

### Resolution
```bash
# Check blocklist size
redis-cli scard blocklist:ips

# If > 10M entries — clean up expired blocks
redis-cli sscan blocklist:ips 0 COUNT 1000 | while read ip; do
  if [ -z "$(redis-cli get blocklist:ip:ttl:$ip)" ]; then
    redis-cli srem blocklist:ips $ip
  fi
done

# Force Bloom filter rebuild in gateway service
# (Scheduled every 60s but can be triggered via admin endpoint)
curl -X POST http://gateway-service:8080/actuator/refresh
```
