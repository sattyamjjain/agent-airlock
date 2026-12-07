package io.github.sattyamjjain.agentairlock.client;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Flow;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

/**
 * A client for {@code airlock serve}: ask whether a tool call may run, get Airlock's verdict.
 *
 * <p>It fails closed: whatever goes wrong (no server, a refused token, a non-200 status, a
 * timeout, an answer that is not a verdict, a token file that cannot be read, a request that
 * cannot be written as JSON) comes back as a {@code deny} verdict from {@link #check}, never
 * as an exception and never as an allow. No runtime dependencies: TCP goes through
 * {@code java.net.http.HttpClient}, a Unix socket ({@code unix:/path}) through a
 * {@code StandardProtocolFamily.UNIX} socket channel.
 *
 * <pre>{@code
 * AirlockClient airlock = AirlockClient.builder().url("unix:/run/airlock/serve.sock").build();
 * Verdict verdict = airlock.check(CheckRequest.of(
 *         new CheckTool("read_file", Map.of("type", "object",
 *                 "properties", Map.of("path", Map.of("type", "string")))),
 *         Map.of("path", "/etc/passwd")));
 * if (!verdict.isAllowed()) throw new SecurityException(verdict.reason());
 * }</pre>
 *
 * <p>Instances are immutable and safe to share between threads.
 */
public final class AirlockClient {

    /** The URL used when neither the builder nor {@code AIRLOCK_SERVE_URL} names one. */
    public static final String DEFAULT_URL = "http://127.0.0.1:8765";

    /** The longest answer read: a verdict is small. */
    static final int MAX_ANSWER_BYTES = 1_048_576;

    private static final Pattern TOKEN = Pattern.compile("[\\x21-\\x7e]+");

    private final String url;
    private final String token;
    private final Path tokenFile;
    private final Duration timeout;
    private volatile HttpClient http;

    private AirlockClient(Builder builder) {
        this.url = builder.url;
        this.token = builder.token;
        this.tokenFile = builder.tokenFile;
        this.timeout = builder.timeout;
    }

    /** A builder whose defaults are read from the environment. */
    public static Builder builder() {
        return new Builder();
    }

    /** A client with every default: {@code builder().build()}. */
    public static AirlockClient fromEnvironment() {
        return builder().build();
    }

    /** Where the client sends checks. */
    public String url() {
        return url;
    }

    /** The deadline for one whole check. */
    public Duration timeout() {
        return timeout;
    }

    /**
     * Decides one call. Never throws: a failure is a {@code deny} verdict whose
     * {@code ruleId} is {@code client_error} and whose {@code retryable} says whether
     * asking again may help. When the request names a {@code requestId}, a verdict for any
     * other id is refused too.
     */
    public Verdict check(CheckRequest request) {
        String id = request == null ? null : request.requestId();
        try {
            if (request == null) {
                throw new CheckFailed("there is no request", false);
            }
            byte[] body;
            try {
                body = request.toJson().getBytes(StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new CheckFailed("the request cannot be sent as JSON (" + e.getMessage() + ")", false);
            }
            byte[] answer = post("/v1/check", body);
            Object document;
            try {
                document = Json.parse(decode(answer));
            } catch (IllegalArgumentException | CharacterCodingException e) {
                throw new CheckFailed("the answer is not JSON", false);
            }
            Verdict verdict;
            try {
                verdict = Verdict.fromJsonValue(document);
            } catch (IllegalArgumentException e) {
                return Verdict.refusal("airlock serve answered something that is not a verdict", id, false);
            }
            if (id != null && !id.isEmpty() && !id.equals(verdict.requestId())) {
                return Verdict.refusal("airlock serve answered for another request", id, false);
            }
            return verdict;
        } catch (CheckFailed e) {
            return Verdict.refusal("Airlock could not be asked (" + e.getMessage() + ")", id, e.retryable);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Verdict.refusal("Airlock could not be asked (the check was interrupted)", id, true);
        } catch (IOException | RuntimeException e) {
            String why = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
            return Verdict.refusal("Airlock could not be asked (" + why + ")", id, true);
        }
    }

    private String bearer() throws CheckFailed {
        String found = token;
        if ((found == null || found.isEmpty()) && tokenFile != null) {
            try {
                found = readToken(tokenFile);
            } catch (IOException | RuntimeException e) {
                throw new CheckFailed("the token file cannot be read (" + e.getMessage() + ")", false);
            }
        }
        if (found == null || found.isEmpty()) {
            return null;
        }
        if (!TOKEN.matcher(found).matches()) {
            throw new CheckFailed("the token holds characters a header cannot carry", false);
        }
        return found;
    }

    /** The first token in {@code path}: one {@code TOKEN [PRINCIPAL]} per line, {@code #} comments. */
    static String readToken(Path path) throws IOException {
        for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            String words = line.split("#", 2)[0].trim();
            if (!words.isEmpty()) {
                return words.split("\\s+")[0];
            }
        }
        return null;
    }

    private byte[] post(String path, byte[] body) throws CheckFailed, IOException, InterruptedException {
        long timeoutMs = timeout.toMillis();
        long deadline = System.nanoTime() + timeout.toNanos();
        String bearer = bearer();
        UnixHttp.Answer answer;
        if (url.startsWith("unix:")) {
            Path socket;
            try {
                socket = Path.of(url.substring("unix:".length()));
            } catch (InvalidPathException e) {
                throw new CheckFailed("the serve URL " + url + " names no usable socket path", false);
            }
            if (socket.toString().isEmpty()) {
                throw new CheckFailed("the serve URL " + url + " names no socket path", false);
            }
            answer = UnixHttp.post(socket, path, body, bearer, deadline, MAX_ANSWER_BYTES, timeoutMs);
        } else {
            answer = postTcp(path, body, bearer, deadline, timeoutMs);
        }
        if (answer.status() != 200) {
            throw serverError(answer.status(), answer.body());
        }
        return answer.body();
    }

    private UnixHttp.Answer postTcp(String path, byte[] body, String bearer, long deadline, long timeoutMs)
            throws CheckFailed, InterruptedException {
        URI target;
        try {
            URI base = new URI(url);
            String scheme = base.getScheme();
            if (scheme == null
                    || !(scheme.equalsIgnoreCase("http") || scheme.equalsIgnoreCase("https"))
                    || base.getHost() == null) {
                throw new CheckFailed("the serve URL " + url + " is not http, https or unix:", false);
            }
            target = base.resolve(path);
        } catch (java.net.URISyntaxException e) {
            throw new CheckFailed("the serve URL " + url + " is not http, https or unix:", false);
        }
        HttpRequest.Builder request = HttpRequest.newBuilder(target)
                .timeout(timeout)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body));
        if (bearer != null) {
            request.header("Authorization", "Bearer " + bearer);
        }
        CompletableFuture<HttpResponse<byte[]>> pending =
                client().sendAsync(request.build(), info -> new LimitedBody(MAX_ANSWER_BYTES));
        long left = deadline - System.nanoTime();
        try {
            HttpResponse<byte[]> response = pending.get(Math.max(1L, TimeUnit.NANOSECONDS.toMillis(left)), TimeUnit.MILLISECONDS);
            return new UnixHttp.Answer(response.statusCode(), response.body());
        } catch (TimeoutException e) {
            pending.cancel(true);
            throw new CheckFailed("no answer in " + timeoutMs + " ms", true);
        } catch (InterruptedException e) {
            pending.cancel(true);
            throw e;
        } catch (ExecutionException e) {
            Throwable cause = e.getCause() == null ? e : e.getCause();
            for (Throwable link = cause; link != null; link = link.getCause()) {
                if (link instanceof CheckFailed failed) {
                    throw failed; // the body was refused (too large)
                }
                if (link instanceof HttpTimeoutException) {
                    throw new CheckFailed("no answer in " + timeoutMs + " ms", true);
                }
            }
            String why = cause.getMessage() == null ? cause.getClass().getSimpleName() : cause.getMessage();
            throw new CheckFailed(why, true);
        }
    }

    private HttpClient client() {
        HttpClient existing = http;
        if (existing == null) {
            synchronized (this) {
                existing = http;
                if (existing == null) {
                    // HTTP/1.1 (airlock serve speaks nothing else), no proxy (the default
                    // proxy selector could route a loopback call elsewhere), no redirects.
                    existing = HttpClient.newBuilder()
                            .version(HttpClient.Version.HTTP_1_1)
                            .proxy(HttpClient.Builder.NO_PROXY)
                            .followRedirects(HttpClient.Redirect.NEVER)
                            .connectTimeout(timeout)
                            .build();
                    http = existing;
                }
            }
        }
        return existing;
    }

    private static String decode(byte[] bytes) throws CharacterCodingException {
        return StandardCharsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString();
    }

    private static CheckFailed serverError(int status, byte[] body) {
        String detail = "";
        try {
            Object parsed = Json.parse(decode(body));
            if (parsed instanceof Map<?, ?> map && map.get("error") instanceof String error) {
                detail = ": " + (error.length() > 300 ? error.substring(0, 300) : error);
            }
        } catch (IllegalArgumentException | CharacterCodingException e) {
            // no JSON error text to keep
        }
        boolean retryable = status >= 500 || status == 429;
        return new CheckFailed("airlock serve answered HTTP " + status + detail, retryable);
    }

    /** Collects a body up to a limit; past it, the exchange is cancelled and refused. */
    private static final class LimitedBody implements HttpResponse.BodySubscriber<byte[]> {
        private final int limit;
        private final CompletableFuture<byte[]> result = new CompletableFuture<>();
        private final ByteArrayOutputStream collected = new ByteArrayOutputStream();
        private Flow.Subscription subscription;

        LimitedBody(int limit) {
            this.limit = limit;
        }

        @Override
        public CompletionStage<byte[]> getBody() {
            return result;
        }

        @Override
        public void onSubscribe(Flow.Subscription subscription) {
            this.subscription = subscription;
            subscription.request(Long.MAX_VALUE);
        }

        @Override
        public void onNext(List<ByteBuffer> items) {
            if (result.isDone()) {
                return;
            }
            for (ByteBuffer item : items) {
                if (collected.size() + item.remaining() > limit) {
                    subscription.cancel();
                    result.completeExceptionally(new CheckFailed("the answer is too large", false));
                    return;
                }
                byte[] chunk = new byte[item.remaining()];
                item.get(chunk);
                collected.write(chunk, 0, chunk.length);
            }
        }

        @Override
        public void onError(Throwable error) {
            result.completeExceptionally(error);
        }

        @Override
        public void onComplete() {
            result.complete(collected.toByteArray());
        }
    }

    /** Settings for an {@link AirlockClient}. */
    public static final class Builder {
        private String url;
        private String token;
        private Path tokenFile;
        private Duration timeout = Duration.ofSeconds(5);

        private Builder() {
            String envUrl = System.getenv("AIRLOCK_SERVE_URL");
            this.url = envUrl == null || envUrl.isEmpty() ? DEFAULT_URL : envUrl;
            String envTokenFile = System.getenv("AIRLOCK_SERVE_TOKEN_FILE");
            if (envTokenFile != null && !envTokenFile.isEmpty()) {
                try {
                    this.tokenFile = Path.of(envTokenFile);
                } catch (InvalidPathException e) {
                    // left unset: a TCP check then goes without a token and is refused
                    this.tokenFile = null;
                }
            }
        }

        /**
         * {@code http://host:port}, {@code https://...} or {@code unix:/path/to/socket}.
         * Default {@code $AIRLOCK_SERVE_URL}, else {@link #DEFAULT_URL}. A URL that is none of
         * these makes every check a deny.
         */
        public Builder url(String url) {
            this.url = url == null ? DEFAULT_URL : url;
            return this;
        }

        /** The bearer token. Default: read from {@link #tokenFile}. Optional on a Unix socket. */
        public Builder token(String token) {
            this.token = token;
            return this;
        }

        /**
         * A file whose first token is used, read on each check (so a rotated token is
         * picked up). Default {@code $AIRLOCK_SERVE_TOKEN_FILE}.
         */
        public Builder tokenFile(Path tokenFile) {
            this.tokenFile = tokenFile;
            return this;
        }

        /** The deadline for one whole check (not an idle timeout). Default 5 seconds. */
        public Builder timeout(Duration timeout) {
            if (timeout == null || timeout.isNegative() || timeout.isZero()) {
                throw new IllegalArgumentException("the timeout must be positive");
            }
            this.timeout = timeout;
            return this;
        }

        /** The client. */
        public AirlockClient build() {
            return new AirlockClient(this);
        }
    }
}
