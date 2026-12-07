package io.github.sattyamjjain.agentairlock.client;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A real {@code airlock serve}, started from this checkout for one test.
 *
 * <p>{@code AIRLOCK_PYTHON} names the interpreter with agent-airlock installed; the default is
 * the checkout's {@code .venv/bin/python} when it exists, else {@code python3}. A server that
 * does not start fails the test: it is never skipped.
 */
final class LiveServer implements AutoCloseable {

    static final String TOKEN = "t".repeat(40);
    private static final Pattern LISTENING = Pattern.compile("listening on (\\S+)");

    final Process process;
    final String url;
    final Path dir;

    private LiveServer(Process process, String url, Path dir) {
        this.process = process;
        this.url = url;
        this.dir = dir;
    }

    /** The checkout the tests read (set by surefire from the pom). */
    static Path repo() {
        String configured = System.getProperty("airlock.repo");
        Path root = configured != null ? Path.of(configured) : Path.of("..", "..");
        return root.toAbsolutePath().normalize();
    }

    static String python() {
        String configured = System.getenv("AIRLOCK_PYTHON");
        if (configured != null && !configured.isEmpty()) {
            return configured;
        }
        Path venv = repo().resolve(".venv").resolve("bin").resolve("python");
        return Files.isExecutable(venv) ? venv.toString() : "python3";
    }

    /** Starts {@code airlock serve} with {@code policyJson}, on TCP or a Unix socket. */
    static LiveServer start(String policyJson, boolean tcp) throws IOException, InterruptedException {
        Path dir = Files.createTempDirectory("alk-"); // owner-only (rwx------) on POSIX
        Path policy = dir.resolve("policy.json");
        Files.writeString(policy, policyJson, StandardCharsets.UTF_8);
        Files.setPosixFilePermissions(policy, PosixFilePermissions.fromString("rw-------"));
        List<String> command = new ArrayList<>(List.of(
                python(), "-m", "agent_airlock.cli", "serve", "--policy", policy.toString()));
        String url = null;
        if (tcp) {
            Path tokenFile = dir.resolve("token");
            Files.writeString(tokenFile, TOKEN + "\n", StandardCharsets.UTF_8);
            Files.setPosixFilePermissions(tokenFile, PosixFilePermissions.fromString("rw-------"));
            command.addAll(List.of("--port", "0", "--token-file", tokenFile.toString()));
        } else {
            Path socket = dir.resolve("s.sock");
            command.addAll(List.of("--socket", socket.toString()));
            url = "unix:" + socket;
        }
        ProcessBuilder builder = new ProcessBuilder(command).redirectOutput(ProcessBuilder.Redirect.DISCARD);
        builder.environment().put("AIRLOCK_STATE_DIR", dir.resolve("state").toString());
        builder.environment().put("AIRLOCK_AUDIT_LOG_PATH", dir.resolve("audit.json").toString());
        Process process = builder.start();
        CompletableFuture<String> address = new CompletableFuture<>();
        StringBuilder stderr = new StringBuilder();
        Thread drain = new Thread(() -> {
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(process.getErrorStream(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    synchronized (stderr) {
                        stderr.append(line).append('\n');
                    }
                    Matcher m = LISTENING.matcher(line);
                    if (m.find()) {
                        address.complete(m.group(1));
                    }
                }
            } catch (IOException e) {
                address.completeExceptionally(e);
            }
            address.completeExceptionally(new IllegalStateException("airlock serve exited"));
        }, "airlock-serve-stderr");
        drain.setDaemon(true);
        drain.start();
        String listening;
        try {
            listening = address.get(30, TimeUnit.SECONDS);
        } catch (Exception e) {
            process.destroyForcibly();
            synchronized (stderr) {
                throw new AssertionError("airlock serve did not start (" + command + "):\n" + stderr, e);
            }
        }
        if (tcp) {
            url = listening.startsWith("http") ? listening : "http://" + listening;
        }
        return new LiveServer(process, url, dir);
    }

    /**
     * The deadline the live tests give the server. A freshly started server on a slow CI
     * runner once took longer than the client's 5 s default to answer its first call; these
     * tests check what it decides, not how fast.
     */
    static final java.time.Duration DEADLINE = java.time.Duration.ofSeconds(30);

    AirlockClient client() {
        return AirlockClient.builder()
                .url(url)
                .token(url.startsWith("unix:") ? null : TOKEN)
                .timeout(DEADLINE)
                .build();
    }

    @Override
    public void close() {
        process.destroy(); // SIGTERM: the server closes its listener and removes the socket
        try {
            if (!process.waitFor(10, TimeUnit.SECONDS)) {
                process.destroyForcibly();
            }
        } catch (InterruptedException e) {
            process.destroyForcibly();
            Thread.currentThread().interrupt();
        }
    }
}
