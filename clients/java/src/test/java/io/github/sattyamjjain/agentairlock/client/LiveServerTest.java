package io.github.sattyamjjain.agentairlock.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Map;
import org.junit.jupiter.api.Test;

/** The client against a real {@code airlock serve} started from this checkout. */
class LiveServerTest {

    private static final String POLICY =
            "{\"schema_version\":1,\"allowed_tools\":[\"lookup\"],\"default_deny\":true}";

    private static final CheckTool LOOKUP = new CheckTool("lookup", Map.of(
            "type", "object",
            "properties", Map.of("city", Map.of("type", "string")),
            "required", java.util.List.of("city"),
            "additionalProperties", false));

    @Test
    void overTcpTheTokenIsSentAndAWrongOneIsADeny() throws Exception {
        try (LiveServer server = LiveServer.start(POLICY, true)) {
            CheckRequest request = CheckRequest.of(LOOKUP, Map.of("city", "Pune")).withRequestId("q1");
            Verdict good = AirlockClient.builder().timeout(LiveServer.DEADLINE).url(server.url).token(LiveServer.TOKEN).build().check(request);
            assertEquals(Decision.ALLOW, good.decision(), good.reason());
            assertEquals("q1", good.requestId());
            assertFalse(good.inputDigest().isEmpty());

            Verdict bad = AirlockClient.builder().timeout(LiveServer.DEADLINE).url(server.url).token("x".repeat(40)).build().check(request);
            assertEquals(Decision.DENY, bad.decision());
            assertEquals(Boolean.FALSE, bad.retryable()); // a refused token fails the same way every time
            assertTrue(bad.reason().contains("HTTP 401"), bad.reason());

            Verdict none = AirlockClient.builder().timeout(LiveServer.DEADLINE).url(server.url).build().check(request);
            assertEquals(Decision.DENY, none.decision());

            Verdict denied = AirlockClient.builder().timeout(LiveServer.DEADLINE).url(server.url).token(LiveServer.TOKEN).build()
                    .check(CheckRequest.of(new CheckTool("wipe", LOOKUP.inputSchema()), Map.of("city", "Pune")));
            assertEquals(Decision.DENY, denied.decision());
            assertTrue(denied.reason().startsWith("AIRLOCK_BLOCK"), denied.reason());
            assertFalse("client_error".equals(denied.ruleId()), "the server decided, not the client");
        }
    }

    @Test
    void overAUnixSocketAGhostArgumentComesBackStripped() throws Exception {
        try (LiveServer server = LiveServer.start(POLICY, false)) {
            Verdict verdict = server.client().check(
                    CheckRequest.of(LOOKUP, Map.of("city", "Pune", "force", true)));
            assertEquals(Decision.ALLOW, verdict.decision(), verdict.reason());
            assertEquals(Map.of("city", "Pune"), verdict.updatedArguments());
        }
    }
}
