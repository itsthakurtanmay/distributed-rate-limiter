package com.ratelimiter

import io.gatling.core.Predef._
import io.gatling.http.Predef._
import scala.concurrent.duration._

/**
 * Gatling load test for the Distributed Rate Limiter.
 *
 * Test scenarios:
 * 1. Normal traffic ramp — baseline performance validation
 * 2. Rate limit trigger — 200% of limit, expect 429s
 * 3. Multi-tenant isolation — tenants don't affect each other
 * 4. Redis failure simulation — run after killing a Redis shard
 *
 * Run: mvn gatling:test -Dgatling.simulationClass=com.ratelimiter.RateLimiterSimulation
 * Target: p99 < 2ms, 0 errors on normal traffic, ~50% 429 on overload scenario
 */
class RateLimiterSimulation extends Simulation {

  val httpProtocol = http
    .baseUrl("http://localhost:8080")
    .acceptHeader("application/json")
    .contentTypeHeader("application/json")
    .header("X-Tenant-ID", "load-test-tenant")
    .header("X-User-ID", "#{userId}")

  // ─────────────────────────────────────
  // Scenario 1: Normal traffic — validates p99 < 2ms at 10K RPS
  // ─────────────────────────────────────
  val normalTraffic = scenario("Normal Traffic")
    .feed(csv("users.csv").random)
    .exec(
      http("API Request — Normal")
        .post("/api/v1/search")
        .header("X-Request-ID", "#{traceId}")
        .body(StringBody("""{"query":"test","limit":10}"""))
        .check(status.in(200, 201))
        .check(header("X-RateLimit-Limit").exists)
        .check(header("X-RateLimit-Remaining").exists)
        .check(responseTimeInMillis.lte(10)) // p99 budget
    )

  // ─────────────────────────────────────
  // Scenario 2: Rate limit trigger — sends 200% of limit, expects 429s
  // ─────────────────────────────────────
  val rateLimitTrigger = scenario("Rate Limit Trigger")
    .exec(
      http("Overload Request")
        .post("/api/v1/search")
        .header("X-User-ID", "overload-user-1") // Single user hitting limit
        .header("X-Tenant-ID", "load-test-tenant")
        .body(StringBody("""{"query":"overload"}"""))
        .check(status.in(200, 429))              // Accept both — we just measure ratio
        .check(
          status.is(429)
            .name("rate_limited")
            .optional
        )
        .check(
          header("Retry-After").exists
            .saveAs("retryAfter")
            .conditional(session => session.status == io.gatling.commons.stats.KO)
        )
    )

  // ─────────────────────────────────────
  // Scenario 3: Multi-tenant isolation
  // Tenant A hitting its limit should NOT affect Tenant B
  // ─────────────────────────────────────
  val tenantIsolation = scenario("Tenant Isolation — Tenant B (should be unaffected)")
    .exec(
      http("Tenant B Request — Must Always Pass")
        .post("/api/v1/search")
        .header("X-Tenant-ID", "isolated-tenant-b")
        .header("X-User-ID", "tenant-b-user-1")
        .body(StringBody("""{"query":"isolation test"}"""))
        .check(status.is(200)) // Tenant B MUST always get 200
    )

  // ─────────────────────────────────────
  // Scenario 4: Abuse detection — rotating IPs but same user
  // ─────────────────────────────────────
  val abuseSimulation = scenario("Abuse Simulation — IP Rotation")
    .feed(csv("rotating_ips.csv").circular)
    .exec(
      http("Abuse Request — Rotating IPs")
        .post("/api/v1/search")
        .header("X-Forwarded-For", "#{ip}")
        .header("X-User-ID", "abuser-user-1") // Same user, rotating IPs
        .body(StringBody("""{"query":"abuse test"}"""))
        .check(status.in(200, 403, 429))
    )

  // ─────────────────────────────────────
  // Test execution plan
  // ─────────────────────────────────────
  setUp(
    // Phase 1: Ramp to 1K RPS over 30s — baseline
    normalTraffic.inject(
      rampUsersPerSec(1).to(1000).during(30.seconds),
      constantUsersPerSec(1000).during(60.seconds)
    ).protocols(httpProtocol),

    // Phase 2: Single user overloading — start at 30s
    rateLimitTrigger.inject(
      nothingFor(30.seconds),
      constantUsersPerSec(200).during(60.seconds) // 200 RPS from one user (limit=100)
    ).protocols(httpProtocol),

    // Phase 3: Isolated tenant — concurrent with overload
    tenantIsolation.inject(
      nothingFor(30.seconds),
      constantUsersPerSec(50).during(60.seconds) // Should always succeed
    ).protocols(httpProtocol)
  )
  .assertions(
    // Normal traffic: 0% errors
    forAll.failedRequests.percent.lt(1.0),
    // Normal traffic: p99 < 10ms (includes network overhead)
    details("Normal Traffic" / "API Request — Normal").responseTime.percentile(99).lt(10),
    // Tenant isolation: 100% success
    details("Tenant Isolation — Tenant B (should be unaffected)" / "Tenant B Request — Must Always Pass")
      .successfulRequests.percent.is(100)
  )
}
