package com.ratelimiter.event;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.micrometer.core.instrument.MeterRegistry;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.kafka.core.KafkaTemplate;
import org.springframework.stereotype.Component;

/**
 * Kafka producer for rate events.
 *
 * Produces to "rate-events" topic — consumed by Abuse Detection Service.
 *
 * Design decisions:
 * - Fire-and-forget: gateway does NOT wait for Kafka ack (async send)
 * - acks=1: leader acknowledgment only — throughput over durability here
 * - Key = tenantId: ensures all events for a tenant go to the same partition
 *   → ordered processing per tenant in the consumer
 * - Failures are logged and metered but NEVER propagate to the gateway filter
 *   Kafka being down should NEVER cause rate limiting to fail
 */
@Slf4j
@Component
@RequiredArgsConstructor
public class RateEventProducer {

    public static final String RATE_EVENTS_TOPIC = "rate-events";

    private final KafkaTemplate<String, String> kafkaTemplate;
    private final ObjectMapper objectMapper;
    private final MeterRegistry meterRegistry;

    /**
     * Emit a rate event asynchronously — fire and forget.
     * This method MUST NOT throw exceptions — gateway filter must not be affected.
     */
    public void emit(RateEvent event) {
        try {
            String payload = objectMapper.writeValueAsString(event);

            kafkaTemplate.send(RATE_EVENTS_TOPIC, event.getTenantId(), payload)
                    .whenComplete((result, ex) -> {
                        if (ex != null) {
                            log.warn("Failed to emit rate event to Kafka: traceId={} error={}",
                                    event.getTraceId(), ex.getMessage());
                            meterRegistry.counter("kafka.produce.errors",
                                    "topic", RATE_EVENTS_TOPIC).increment();
                        } else {
                            meterRegistry.counter("kafka.produce.success",
                                    "topic", RATE_EVENTS_TOPIC).increment();
                        }
                    });

        } catch (Exception e) {
            // Must not propagate — Kafka failure is not a gateway failure
            log.error("Unexpected error emitting rate event: {}", e.getMessage());
        }
    }
}
