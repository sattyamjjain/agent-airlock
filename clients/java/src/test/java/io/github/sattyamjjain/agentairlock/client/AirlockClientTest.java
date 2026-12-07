package io.github.sattyamjjain.agentairlock.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** The client's fail-closed paths, against scripted servers and no server at all. */
class AirlockClientTest {

    private static final CheckRequest REQUEST = CheckRequest.of(
            new CheckTool("lookup", Map.of("type", "object", "properties", Map.of("city", Map.of("type", "string")))),
            Map.of("city", "Pune"));

    private static final String ALLOW =
            "{\"decision\":\"allow\",\"input_digest\":\"d\",\"request_id\":\"r\",\"schema\":\"airlock.verdict/v1\"}";

    /**
     * A client for a server that answers. Its deadline is generous: a slow CI runner once
     * took longer than 500 ms to answer from a local fake server, and these tests check what
     * the client does with an answer, not how fast it came.
     */
    private static AirlockClient client(String url) {
        return AirlockClient.builder().url(url).timeout(Duration.ofSeconds(10)).build();
    }

    /** A client whose deadline is the subject of the test. */
    private static AirlockClient shortDeadline(String url) {
        return AirlockClient.builder().url(url).timeout(Duration.ofMillis(500)).build();
    }

    private static void assertRefused(Verdict verdict, boolean retryable) {
        assertEquals(Decision.DENY, verdict.decision());
        assertEquals("client_error", verdict.ruleId());
        assertEquals("policy_indeterminate", verdict.blockReason());
        assertTrue(verdict.reason().startsWith("AIRLOCK_BLOCK: "), verdict.reason());
        assertTrue(verdict.reason().endsWith(", so the call is refused"), verdict.reason());
        assertEquals(retryable, verdict.retryable(), verdict.reason());
        assertFalse(verdict.isAllowed());
    }

    @Test
    void anUnreachableSocketIsADenyNotAnException() {
        Verdict verdict = shortDeadline("unix:/nonexistent/airlock.sock").check(REQUEST);
        assertRefused(verdict, true);
        assertEquals("client", verdict.requestId());
    }

    @Test
    void aClosedTcpPortIsADeny() throws Exception {
        int port;
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            port = socket.getLocalPort();
        }
        assertRefused(client("http://127.0.0.1:" + port).check(REQUEST.withRequestId("r9")), true);
        assertEquals("r9", client("http://127.0.0.1:" + port).check(REQUEST.withRequestId("r9")).requestId());
    }

    @Test
    void aUrlThatIsNotHttpHttpsOrUnixIsADeny() {
        for (String url : List.of("ftp://example.com", "unix:", "not a url", "http:/no-host", "file:///etc/passwd")) {
            assertRefused(client(url).check(REQUEST), false);
        }
    }

    @Test
    void aTokenFileThatCannotBeReadIsADeny() {
        Verdict verdict = AirlockClient.builder()
                .url("http://127.0.0.1:9")
                .tokenFile(Path.of("/nonexistent/token"))
                .build()
                .check(REQUEST);
        assertRefused(verdict, false);
        assertTrue(verdict.reason().contains("token file"), verdict.reason());
    }

    @Test
    void aRequestJsonCannotCarryIsRefusedAndNeverSent() throws Exception {
        try (FakeServer server = FakeServer.tcp(FakeServer.answer(200, ALLOW))) {
            AirlockClient airlock = client(server.url);
            assertRefused(airlock.check(CheckRequest.of(REQUEST.tool(), Map.of("n", Double.NaN))), false);
            assertRefused(airlock.check(CheckRequest.of(REQUEST.tool(), Map.of("s", "\ud800"))), false);
            assertRefused(airlock.check(CheckRequest.of(REQUEST.tool(), Map.of("o", new Object()))), false);
            assertRefused(airlock.check(null), false);
            assertEquals(List.of(), server.requests);
        }
    }

    @Test
    void aTokenAHeaderCannotCarryIsRefusedAndNeverSent() throws Exception {
        try (FakeServer server = FakeServer.tcp(FakeServer.answer(200, ALLOW))) {
            Verdict verdict = AirlockClient.builder().url(server.url).token("abc\r\nX-Evil: 1").build().check(REQUEST);
            assertRefused(verdict, false);
            assertEquals(List.of(), server.requests);
        }
    }

    @Test
    void theTokenFromTheFileIsSentOverTcp() throws Exception {
        Path dir = Files.createTempDirectory("alk-token-");
        Path file = dir.resolve("token");
        Files.writeString(file, "# serve tokens\n\n  " + "k".repeat(40) + " ops-agent # the principal\n");
        try (FakeServer server = FakeServer.tcp(FakeServer.answer(200, ALLOW))) {
            Verdict verdict = AirlockClient.builder().url(server.url).tokenFile(file).build().check(REQUEST);
            assertEquals(Decision.ALLOW, verdict.decision());
            String sent = server.requests.get(0);
            assertTrue(sent.startsWith("POST /v1/check HTTP/1.1\r\n"), sent);
            assertTrue(sent.contains("Authorization: Bearer " + "k".repeat(40) + "\r\n"), sent);
            assertTrue(sent.toLowerCase(java.util.Locale.ROOT).contains("content-type: application/json"), sent);
            assertFalse(sent.toLowerCase(java.util.Locale.ROOT).contains("transfer-encoding"), sent);
            assertTrue(sent.endsWith(REQUEST.toJson()), sent);
        } finally {
            Files.deleteIfExists(file);
            Files.deleteIfExists(dir);
        }
    }

    @Test
    void overAUnixSocketTheRequestIsWellFormedHttp() throws Exception {
        try (FakeServer server = FakeServer.unix(FakeServer.answer(200, ALLOW))) {
            Verdict verdict = AirlockClient.builder().url(server.url).token("s".repeat(40)).build().check(REQUEST);
            assertEquals(Decision.ALLOW, verdict.decision());
            String sent = server.requests.get(0);
            assertTrue(sent.startsWith("POST /v1/check HTTP/1.1\r\nHost: localhost\r\n"), sent);
            assertTrue(sent.contains("Content-Length: " + REQUEST.toJson().getBytes(StandardCharsets.UTF_8).length), sent);
            assertTrue(sent.contains("Authorization: Bearer " + "s".repeat(40)), sent);
            assertTrue(sent.endsWith(REQUEST.toJson()), sent);
        }
    }

    private static FakeServer.Responder trickle() {
        return out -> {
            out.write("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100000\r\n\r\n"
                    .getBytes(StandardCharsets.US_ASCII));
            for (int i = 0; i < 100; i++) {
                out.write(' ');
                out.flush();
                Thread.sleep(100);
            }
        };
    }

    @Test
    void aServerThatTricklesBytesIsRefusedAtTheDeadline() throws Exception {
        for (boolean tcp : new boolean[] {true, false}) {
            try (FakeServer server = tcp ? FakeServer.tcp(trickle()) : FakeServer.unix(trickle())) {
                long started = System.nanoTime();
                Verdict verdict = shortDeadline(server.url).check(REQUEST);
                long tookMs = (System.nanoTime() - started) / 1_000_000;
                assertRefused(verdict, true);
                assertTrue(tookMs < 3000, "the deadline held: " + tookMs + " ms");
            }
        }
    }

    @Test
    void anAnswerThatIsNotAVerdictIsADeny() throws Exception {
        List<String> answers = List.of(
                "{\"decision\":\"allow\",\"request_id\":\"r\",\"input_digest\":\"\",\"updated_arguments\":\"x\"}",
                "{\"decision\":\"allow\",\"request_id\":\"r\"}",
                "{\"decision\":\"yes\",\"request_id\":\"r\",\"input_digest\":\"\"}",
                "{\"decision\":\"allow\",\"request_id\":\"r\",\"input_digest\":\"\",\"schema\":\"airlock.verdict/v9\"}",
                "[\"allow\"]");
        for (boolean tcp : new boolean[] {true, false}) {
            for (String answer : answers) {
                try (FakeServer server = tcp ? FakeServer.tcp(FakeServer.answer(200, answer))
                        : FakeServer.unix(FakeServer.answer(200, answer))) {
                    Verdict verdict = client(server.url).check(REQUEST);
                    assertRefused(verdict, false);
                    assertTrue(verdict.reason().contains("not a verdict"), verdict.reason());
                }
            }
        }
    }

    @Test
    void anAnswerThatIsNotStrictJsonIsADeny() throws Exception {
        for (String answer : List.of(
                "not json",
                "{\"decision\":\"deny\",\"decision\":\"allow\",\"request_id\":\"r\",\"input_digest\":\"\"}",
                ALLOW + " trailing")) {
            try (FakeServer server = FakeServer.tcp(FakeServer.answer(200, answer))) {
                Verdict verdict = client(server.url).check(REQUEST);
                assertRefused(verdict, false);
                assertTrue(verdict.reason().contains("not JSON"), verdict.reason());
            }
        }
    }

    @Test
    void aNon200StatusIsADenyAndSaysWhetherToRetry() throws Exception {
        try (FakeServer server = FakeServer.unix(FakeServer.answer(503, "{\"error\":\"too many decisions in flight\"}"))) {
            Verdict verdict = client(server.url).check(REQUEST);
            assertRefused(verdict, true);
            assertTrue(verdict.reason().contains("HTTP 503: too many decisions in flight"), verdict.reason());
        }
        try (FakeServer server = FakeServer.tcp(FakeServer.answer(401, "{\"error\":\"a valid bearer token is required\"}"))) {
            Verdict verdict = client(server.url).check(REQUEST);
            assertRefused(verdict, false);
            assertTrue(verdict.reason().contains("HTTP 401"), verdict.reason());
        }
        try (FakeServer server = FakeServer.tcp(FakeServer.answer(200 + 1, ALLOW))) {
            assertRefused(client(server.url).check(REQUEST), false);
        }
    }

    @Test
    void anAnswerOverTheSizeLimitIsADeny() throws Exception {
        String huge = "{\"pad\":\"" + "x".repeat(AirlockClient.MAX_ANSWER_BYTES) + "\"}";
        for (boolean tcp : new boolean[] {true, false}) {
            try (FakeServer server = tcp ? FakeServer.tcp(FakeServer.answer(200, huge))
                    : FakeServer.unix(FakeServer.answer(200, huge))) {
                Verdict verdict = client(server.url).check(REQUEST);
                assertRefused(verdict, false);
                assertTrue(verdict.reason().contains("too large"), verdict.reason());
            }
        }
    }

    @Test
    void aChunkedAnswerOverAUnixSocketIsADeny() throws Exception {
        FakeServer.Responder chunked = out -> out.write(
                ("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + Integer.toHexString(ALLOW.length())
                        + "\r\n" + ALLOW + "\r\n0\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
        try (FakeServer server = FakeServer.unix(chunked)) {
            assertRefused(client(server.url).check(REQUEST), false);
        }
    }

    @Test
    void aRedirectIsNotFollowed() throws Exception {
        try (FakeServer elsewhere = FakeServer.tcp(FakeServer.answer(200, ALLOW));
                FakeServer server = FakeServer.tcp(out -> out.write(("HTTP/1.1 307 Temporary Redirect\r\nLocation: "
                        + elsewhere.url + "/v1/check\r\nContent-Length: 0\r\n\r\n").getBytes(StandardCharsets.US_ASCII)))) {
            Verdict verdict = client(server.url).check(REQUEST);
            assertRefused(verdict, false);
            assertTrue(verdict.reason().contains("HTTP 307"), verdict.reason());
            assertEquals(List.of(), elsewhere.requests);
        }
    }

    @Test
    void theDefaultProxySelectorIsNotUsed() throws Exception {
        java.net.ProxySelector previous = java.net.ProxySelector.getDefault();
        try (FakeServer proxy = FakeServer.tcp(FakeServer.answer(200, ALLOW));
                FakeServer server = FakeServer.tcp(FakeServer.answer(200, ALLOW))) {
            int port = Integer.parseInt(proxy.url.substring(proxy.url.lastIndexOf(':') + 1));
            java.net.ProxySelector.setDefault(java.net.ProxySelector.of(
                    new java.net.InetSocketAddress(InetAddress.getLoopbackAddress(), port)));
            Verdict verdict = client(server.url).check(REQUEST);
            assertEquals(Decision.ALLOW, verdict.decision(), verdict.reason());
            assertEquals(1, server.requests.size());
            assertEquals(List.of(), proxy.requests);
        } finally {
            java.net.ProxySelector.setDefault(previous);
        }
    }

    @Test
    void headersOverTheLimitOverAUnixSocketAreADeny() throws Exception {
        FakeServer.Responder bloated = out -> out.write(
                ("HTTP/1.1 200 OK\r\nX-Pad: " + "p".repeat(UnixHttp.MAX_HEADER_BYTES) + "\r\n\r\n" + ALLOW)
                        .getBytes(StandardCharsets.US_ASCII));
        try (FakeServer server = FakeServer.unix(bloated)) {
            Verdict verdict = client(server.url).check(REQUEST);
            assertRefused(verdict, false);
            assertTrue(verdict.reason().contains("headers are too large"), verdict.reason());
        }
    }

    @Test
    void anAnswerCutShortIsARetryableDeny() throws Exception {
        FakeServer.Responder cut = out -> out.write(
                "HTTP/1.1 200 OK\r\nContent-Length: 500\r\n\r\n{\"decision\"".getBytes(StandardCharsets.US_ASCII));
        try (FakeServer server = FakeServer.unix(cut)) {
            assertRefused(client(server.url).check(REQUEST), true);
        }
    }

    @Test
    void aVerdictForAnotherRequestIsADeny() throws Exception {
        for (boolean tcp : new boolean[] {true, false}) {
            try (FakeServer server = tcp ? FakeServer.tcp(FakeServer.answer(200, ALLOW))
                    : FakeServer.unix(FakeServer.answer(200, ALLOW))) {
                Verdict verdict = client(server.url).check(REQUEST.withRequestId("mine"));
                assertRefused(verdict, false);
                assertEquals("mine", verdict.requestId());
                assertTrue(verdict.reason().contains("answered for another request"), verdict.reason());
                // A request that names no id (null or empty) takes the verdict's own.
                assertEquals(Decision.ALLOW, client(server.url).check(REQUEST).decision());
                assertEquals(Decision.ALLOW, client(server.url).check(REQUEST.withRequestId("")).decision());
                assertEquals(Decision.ALLOW, client(server.url).check(REQUEST.withRequestId("r")).decision());
            }
        }
    }

    @Test
    void anAllowIsReadWithEveryField() throws Exception {
        String answer = "{\"block_reason\":null,\"decision\":\"allow\",\"fix_hints\":[],\"input_digest\":\"9b\","
                + "\"policy_digest\":\"4e\",\"policy_layer\":null,\"reason\":null,\"request_id\":\"r1\","
                + "\"retryable\":null,\"rule_id\":null,\"schema\":\"airlock.verdict/v1\",\"shadow_refusals\":[],"
                + "\"updated_arguments\":{\"city\":\"Pune\"},\"a_later_field\":1}";
        try (FakeServer server = FakeServer.unix(FakeServer.answer(200, answer))) {
            Verdict verdict = client(server.url).check(REQUEST.withRequestId("r1"));
            assertTrue(verdict.isAllowed());
            assertEquals(Map.of("city", "Pune"), verdict.updatedArguments());
            assertEquals("9b", verdict.inputDigest());
            assertEquals("4e", verdict.policyDigest());
        }
    }
}
