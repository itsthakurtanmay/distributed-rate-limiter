-- Token bucket rate limiting.
-- Stored as a Redis Hash: {tokens: float, last_refill_ts: long}
-- Executes ATOMICALLY — no separate read-modify-write race.
--
-- Best for: APIs that want to allow burst traffic up to (capacity) tokens
-- while enforcing a long-term refill rate.
--
-- KEYS[1] = bucket key  e.g. {tenant-42}.bucket:user:u-1:POST_v1_upload
-- ARGV[1] = capacity (max tokens in bucket)
-- ARGV[2] = refill_rate (tokens per second)
-- ARGV[3] = current epoch milliseconds
-- ARGV[4] = tokens_requested (usually 1)
--
-- Returns: {allowed (0|1), remaining_tokens (floored), capacity}

local key = KEYS[1]
local capacity = tonumber(ARGV[1])
local refill_rate = tonumber(ARGV[2])
local now_ms = tonumber(ARGV[3])
local requested = tonumber(ARGV[4])

local bucket = redis.call('HMGET', key, 'tokens', 'last_refill_ts')
local tokens = tonumber(bucket[1])
local last_refill_ts = tonumber(bucket[2])

-- First request — fill bucket to capacity
if tokens == nil or last_refill_ts == nil then
    tokens = capacity
    last_refill_ts = now_ms
end

-- Refill tokens based on elapsed time
local elapsed_seconds = (now_ms - last_refill_ts) / 1000.0
local refill_amount = elapsed_seconds * refill_rate
tokens = math.min(capacity, tokens + refill_amount)
last_refill_ts = now_ms

-- Check if enough tokens available
if tokens < requested then
    -- Save updated state even on deny (so refill timestamp advances)
    redis.call('HMSET', key, 'tokens', tokens, 'last_refill_ts', last_refill_ts)
    redis.call('EXPIRE', key, math.ceil(capacity / refill_rate) * 2)
    return {0, math.floor(tokens), capacity}
end

-- Consume tokens
tokens = tokens - requested
redis.call('HMSET', key, 'tokens', tokens, 'last_refill_ts', last_refill_ts)
redis.call('EXPIRE', key, math.ceil(capacity / refill_rate) * 2)

return {1, math.floor(tokens), capacity}
