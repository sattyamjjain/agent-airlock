package io.github.sattyamjjain.agentairlock.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/**
 * Conformance: every shared door vector ({@code conformance/door_vectors/v1}) through a real
 * {@code airlock serve}, over a Unix socket and over TCP with a token, read back through this
 * client. Each vector's request is parsed with {@link CheckRequest#fromJson}, which refuses
 * a key the model lacks, so a field added to the wire format fails here.
 */
class DoorVectorsTest {

    private static Path vectors() {
        return LiveServer.repo().resolve("conformance").resolve("door_vectors").resolve("v1");
    }

    private static List<Path> files() throws IOException {
        try (Stream<Path> listing = Files.list(vectors())) {
            return listing
                    .filter(p -> p.getFileName().toString().endsWith(".json"))
                    .filter(p -> !p.getFileName().toString().equals("index.json"))
                    .sorted()
                    .toList();
        }
    }

    @Test
    void theVectorsAreThere() throws IOException {
        assertTrue(files().size() >= 10, "found " + files().size() + " vector files");
    }

    @TestFactory
    Stream<DynamicTest> everyVectorGetsItsVerdict() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (Path file : files()) {
            Map<String, Object> document =
                    Wire.object(Json.parse(Files.readString(file, StandardCharsets.UTF_8)), "file");
            for (Object raw : (List<?>) document.get("configurations")) {
                Map<String, Object> configuration = Wire.object(raw, "configuration");
                for (boolean tcp : new boolean[] {false, true}) {
                    String name = file.getFileName() + " / " + configuration.get("id")
                            + (tcp ? " (tcp)" : " (unix socket)");
                    tests.add(DynamicTest.dynamicTest(name, () -> run(configuration, tcp)));
                }
            }
        }
        return tests.stream();
    }

    private static void run(Map<String, Object> configuration, boolean tcp) throws Exception {
        String policy = Json.write(configuration.get("policy"));
        List<String> failures = new ArrayList<>();
        int checked = 0;
        try (LiveServer server = LiveServer.start(policy, tcp)) {
            AirlockClient client = server.client();
            for (Object raw : (List<?>) configuration.get("vectors")) {
                Map<String, Object> vector = Wire.object(raw, "vector");
                CheckRequest request = CheckRequest.fromJson(Json.write(vector.get("request")));
                Verdict verdict = client.check(request);
                Map<String, Object> got = Wire.object(Json.parse(verdict.toJson()), "verdict");
                for (Map.Entry<String, Object> expected : Wire.object(vector.get("expect"), "expect").entrySet()) {
                    Object actual = got.get(expected.getKey());
                    if (!Objects.equals(actual, expected.getValue())) {
                        failures.add(vector.get("id") + ": " + expected.getKey() + " " + actual
                                + " != " + expected.getValue() + " (" + verdict.reason() + ")");
                    }
                }
                checked++;
            }
        }
        assertTrue(checked > 0, "the configuration holds no vector");
        assertEquals(List.of(), failures);
    }
}
