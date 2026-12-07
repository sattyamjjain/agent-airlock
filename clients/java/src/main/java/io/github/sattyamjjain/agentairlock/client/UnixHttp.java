package io.github.sattyamjjain.agentairlock.client;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.ByteBuffer;
import java.nio.channels.SelectionKey;
import java.nio.channels.Selector;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * One HTTP/1.1 {@code POST} over a Unix domain socket ({@code UnixDomainSocketAddress} and a
 * {@code StandardProtocolFamily.UNIX} {@link SocketChannel}, Java 16 and later), since
 * {@code java.net.http.HttpClient} speaks only TCP.
 *
 * <p>The channel is non-blocking and every wait is bounded by one deadline for the whole
 * exchange, so a server that trickles bytes cannot hold a check open. {@code airlock serve}
 * answers with {@code Content-Length} and {@code Connection: close}; a chunked answer, a
 * header block over {@link #MAX_HEADER_BYTES} or a body over the client's limit is refused.
 * See https://docs.oracle.com/en/java/javase/17/docs/api/java.base/java/nio/channels/SocketChannel.html
 */
final class UnixHttp {

    /** The longest header block read. */
    static final int MAX_HEADER_BYTES = 65_536;

    private static final Pattern STATUS = Pattern.compile("HTTP/1\\.[01] (\\d{3})(?: .*)?");
    private static final byte[] END_OF_HEADERS = {'\r', '\n', '\r', '\n'};

    private UnixHttp() {}

    /** A status and a body. */
    record Answer(int status, byte[] body) {}

    static Answer post(
            Path socket, String path, byte[] body, String token, long deadline, int maxBody, long timeoutMs)
            throws CheckFailed, IOException {
        StringBuilder head = new StringBuilder()
                .append("POST ").append(path).append(" HTTP/1.1\r\n")
                .append("Host: localhost\r\n")
                .append("Content-Type: application/json\r\n")
                .append("Content-Length: ").append(body.length).append("\r\n")
                .append("Connection: close\r\n");
        if (token != null) {
            head.append("Authorization: Bearer ").append(token).append("\r\n");
        }
        head.append("\r\n");
        byte[] headBytes = head.toString().getBytes(StandardCharsets.US_ASCII);
        ByteBuffer out = ByteBuffer.allocate(headBytes.length + body.length);
        out.put(headBytes).put(body).flip();

        try (SocketChannel channel = SocketChannel.open(StandardProtocolFamily.UNIX);
                Selector selector = Selector.open()) {
            channel.configureBlocking(false);
            SelectionKey key = channel.register(selector, 0);
            if (!channel.connect(UnixDomainSocketAddress.of(socket))) {
                while (!channel.finishConnect()) {
                    await(selector, key, SelectionKey.OP_CONNECT, deadline, timeoutMs);
                }
            }
            while (out.hasRemaining()) {
                if (channel.write(out) == 0) {
                    await(selector, key, SelectionKey.OP_WRITE, deadline, timeoutMs);
                }
            }
            return read(channel, selector, key, deadline, maxBody, timeoutMs);
        }
    }

    private static Answer read(
            SocketChannel channel, Selector selector, SelectionKey key, long deadline, int maxBody, long timeoutMs)
            throws CheckFailed, IOException {
        ByteArrayOutputStream received = new ByteArrayOutputStream();
        ByteBuffer buffer = ByteBuffer.allocate(16_384);
        int headerEnd = -1;
        int status = 0;
        long contentLength = -1;
        while (true) {
            if (headerEnd >= 0 && contentLength >= 0 && received.size() - headerEnd >= contentLength) {
                break;
            }
            buffer.clear();
            int n = channel.read(buffer);
            if (n < 0) {
                break;
            }
            if (n == 0) {
                await(selector, key, SelectionKey.OP_READ, deadline, timeoutMs);
                continue;
            }
            received.write(buffer.array(), 0, n);
            if (headerEnd < 0) {
                byte[] sofar = received.toByteArray();
                int end = indexOf(sofar, END_OF_HEADERS);
                if (end > MAX_HEADER_BYTES || (end < 0 && sofar.length > MAX_HEADER_BYTES)) {
                    throw new CheckFailed("the answer's headers are too large", false);
                }
                if (end < 0) {
                    continue;
                }
                headerEnd = end + END_OF_HEADERS.length;
                String headers = new String(sofar, 0, end, StandardCharsets.ISO_8859_1);
                status = status(headers);
                contentLength = contentLength(headers);
            }
            if (received.size() - headerEnd > maxBody) {
                throw new CheckFailed("the answer is too large", false);
            }
        }
        if (headerEnd < 0) {
            throw new CheckFailed("the connection closed without an answer", true);
        }
        byte[] all = received.toByteArray();
        int length = all.length - headerEnd;
        if (contentLength >= 0) {
            if (length < contentLength) {
                throw new CheckFailed("the answer ended early", true);
            }
            length = (int) contentLength;
        }
        byte[] payload = new byte[length];
        System.arraycopy(all, headerEnd, payload, 0, length);
        return new Answer(status, payload);
    }

    private static int status(String headers) throws CheckFailed {
        String first = headers.split("\r\n", 2)[0];
        Matcher m = STATUS.matcher(first);
        if (!m.matches()) {
            throw new CheckFailed("the answer is not HTTP/1.1", false);
        }
        return Integer.parseInt(m.group(1));
    }

    private static long contentLength(String headers) throws CheckFailed {
        long length = -1;
        String[] lines = headers.split("\r\n");
        for (int i = 1; i < lines.length; i++) {
            int colon = lines[i].indexOf(':');
            if (colon <= 0) {
                throw new CheckFailed("the answer has a malformed header", false);
            }
            String name = lines[i].substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = lines[i].substring(colon + 1).trim();
            if (name.equals("transfer-encoding")) {
                throw new CheckFailed("the answer is chunked", false);
            }
            if (name.equals("content-length")) {
                if (length >= 0 || !value.matches("[0-9]{1,10}")) {
                    throw new CheckFailed("the answer's Content-Length cannot be read", false);
                }
                length = Long.parseLong(value);
            }
        }
        return length;
    }

    private static void await(Selector selector, SelectionKey key, int ops, long deadline, long timeoutMs)
            throws CheckFailed, IOException {
        key.interestOps(ops);
        while (true) {
            if (Thread.currentThread().isInterrupted()) {
                throw new CheckFailed("the check was interrupted", true);
            }
            long left = deadline - System.nanoTime();
            if (left <= 0) {
                throw new CheckFailed("no answer in " + timeoutMs + " ms", true);
            }
            int ready = selector.select(Math.max(1L, TimeUnit.NANOSECONDS.toMillis(left)));
            if (ready > 0) {
                selector.selectedKeys().clear();
                return;
            }
        }
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }
}
