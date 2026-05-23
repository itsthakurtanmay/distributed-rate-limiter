# Algorithm Deep Dive — Rate Limiting

## The Boundary Spike Problem (Why Fixed Window Fails)

With a fixed window (e.g. 100 req/min), a client can make **200 requests in 2 seconds**
by straddling a window boundary:

```
Window 1: [50 requests at 11:59:59]
Window 2: [50 requests at 12:00:01]
Total in 2 seconds: 100 requests — but both windows show count=50, both "under limit"
```

This is a real exploit. The sliding window approximation reduces this spike.

---

## Sliding Window Counter (Default Algorithm)

### Formula
```
rate = prev_count × (1 - elapsed_ratio) + curr_count
elapsed_ratio = (now % window_secs) / window_secs
```

### Example
- Window: 60 seconds, Limit: 100
- prev_count (11:59 minute): 80
- curr_count (12:00 minute, 30s in): 40
- elapsed_ratio: 30/60 = 0.5
- rate = 80 × (1 - 0.5) + 40 = 80 × 0.5 + 40 = 40 + 40 = **80**

So even with 80 requests in the previous window and 40 in the current,
the estimated rate is 80 (under limit) — correctly allowing the request.

### Error Bound
The worst-case error is when `prev_count = limit` and elapsed_ratio ≈ 0.
In that case, rate ≈ limit, and the system allows requests that a true
sliding window would deny. The error is bounded to **< 0.1% of window size**.

### Why This Is Used in Production
Cloudflare documented using this exact algorithm for their global rate limiting.
It requires only **2 Redis GET + 1 INCR** per check, executed atomically in Lua.
A true sliding window log requires O(requests) memory per key.

---

## Token Bucket

### Formula
```
tokens = min(capacity, tokens + elapsed_seconds × refill_rate)
```

### When to Use
- File upload APIs: 1 request costs 1 token, but clients can accumulate
  `burst_multiplier × base_rate` tokens during quiet periods
- Batch APIs: a single bulk request might cost 10 tokens

### Redis Storage
```
HSET {tenant}.bucket:user:u-1:POST_v1_upload tokens 95.5 last_refill_ts 1716000060000
```

### Tradeoff vs Sliding Window
Token bucket allows genuine bursting — a client that's been quiet for 10 minutes
can make `10min × refill_rate` requests in one burst. Sliding window prevents this.
Use token bucket only when bursting is a documented product feature.

---

## Algorithm Comparison

| Property | Sliding Window Counter | Token Bucket | Fixed Window |
|----------|----------------------|--------------|--------------|
| Boundary spike | Small (< 0.1%) | None | 2× |
| Memory per key | 2 strings | 1 hash | 1 string |
| Redis ops | 2 GET + 1 INCR | 1 HGETALL + 1 HMSET | 1 INCR |
| Burst tolerance | No | Yes (configurable) | No |
| Implementation complexity | Low | Medium | Trivial |
| Use case | Default | Upload/batch APIs | Degraded fallback |

---

## EWMA Velocity Anomaly Detection

### Why Hard Thresholds Miss Abuse
A hard threshold of 500 RPS doesn't catch a client that normally sends 1 RPS
but suddenly sends 499 RPS — technically under the limit, but almost certainly abusive.

### EWMA Formula
```
new_ewma = alpha × current + (1 - alpha) × old_ewma
```

With alpha = 0.1:
- Response window ≈ 10 data points (if measuring every second, ~10 second window)
- Resistant to momentary spikes — a single data point only moves EWMA by 10%
- Adapts to gradual legitimate growth (e.g. viral product launch)

### Thresholds
```
Alert: deviation > 10x AND current > 100 RPS
Block: deviation > 50x AND current > 500 RPS
```

The minimum RPS thresholds prevent alerting on low-volume noise
(a client going from 1 to 15 RPS is a 14x spike but not suspicious).

---

## Bloom Filter Math

A Bloom filter with:
- **n = 10,000,000** expected entries
- **p = 0.01** (1% false positive rate)

Requires:
- **m = n × ln(p) / ln(2)² ≈ 95,851,651 bits ≈ 11.4 MB**
- **k = (m/n) × ln(2) ≈ 7 hash functions**

At 1% FPR: for every 1000 clean IPs checked, 10 will trigger a Redis confirmation.
This means **99% of blocklist Redis reads are eliminated** for no false negatives.

The filter is rebuilt from Redis every 60 seconds using an atomic reference swap —
no downtime during rebuild.
