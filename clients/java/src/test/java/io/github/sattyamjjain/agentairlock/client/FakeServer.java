package io.github.sattyamjjain.agentairlock.client;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.net.StandardProtocolFamily;
import java.net.UnixDomainSocketAddress;
import java.nio.channels.Channels;
import java.nio.channels.ServerSocketChannel;
import java.nio.channels.SocketChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * A hand-scripted HTTP server on loopback TCP or a Unix socket, for the answers a real
 * {@code airlock serve} never gives (a trickle, a chunked body, a malformed verdict). It
 * records each request it read.
 */
final class FakeServer implements AutoCloseable {

    /** Writes the answer to one request. */
    interface Responder {
        void respond(OutputStream out) throws IOException, InterruptedException;
    }

    final List<String> requests = new CopyOnWriteArrayList<>();
    final String url;
    private final java.io.Closeable listener;
    private final Path dir;

    private FakeServer(String url, java.io.Closeable listener, Path dir) {
        this.url = url;
        this.listener = listener;
        this.dir = dir;
    }

    static FakeServer tcp(Responder responder) throws IOException {
        ServerSocket socket = new ServerSocket(0, 50, InetAddress.getLoopbackAddress());
        FakeServer server = new FakeServer("http://127.0.0.1:" + socket.getLocalPort(), socket, null);
        Thread thread = new Thread(() -> {
            while (!socket.isClosed()) {
                try (Socket connection = socket.accept()) {
                    server.serve(connection.getInputStream(), connection.getOutputStream(), responder);
                } catch (IOException | InterruptedException e) {
                    // the test closed the listener, or the client hung up
                }
            }
        }, "fake-tcp");
        thread.setDaemon(true);
        thread.start();
        return server;
    }

    static FakeServer unix(Responder responder) throws IOException {
        Path dir = Files.createTempDirectory("alk-fake-");
        Path path = dir.resolve("s.sock");
        ServerSocketChannel channel = ServerSocketChannel.open(StandardProtocolFamily.UNIX);
        channel.bind(UnixDomainSocketAddress.of(path));
        FakeServer server = new FakeServer("unix:" + path, channel, dir);
        Thread thread = new Thread(() -> {
            while (channel.isOpen()) {
                try (SocketChannel connection = channel.accept()) {
                    server.serve(Channels.newInputStream(connection), Channels.newOutputStream(connection), responder);
                } catch (IOException | InterruptedException e) {
                    // closed
                }
            }
        }, "fake-unix");
        thread.setDaemon(true);
        thread.start();
        return server;
    }

    private void serve(InputStream in, OutputStream out, Responder responder)
            throws IOException, InterruptedException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int matched = 0;
        while (matched < 4) {
            int b = in.read();
            if (b < 0) {
                return;
            }
            head.write(b);
            matched = (b == (matched % 2 == 0 ? '\r' : '\n')) ? matched + 1 : (b == '\r' ? 1 : 0);
        }
        String headers = head.toString(StandardCharsets.ISO_8859_1);
        int length = 0;
        for (String line : headers.split("\r\n")) {
            if (line.toLowerCase(Locale.ROOT).startsWith("content-length:")) {
                length = Integer.parseInt(line.substring(15).trim());
            }
        }
        byte[] body = in.readNBytes(length);
        requests.add(headers + new String(body, StandardCharsets.UTF_8));
        responder.respond(out);
        out.flush();
    }

    /** A complete answer with {@code status} and {@code body}. */
    static Responder answer(int status, String body) {
        return out -> {
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            out.write(("HTTP/1.1 " + status + " X\r\nContent-Type: application/json\r\nContent-Length: "
                    + bytes.length + "\r\nConnection: close\r\n\r\n").getBytes(StandardCharsets.US_ASCII));
            out.write(bytes);
        };
    }

    @Override
    public void close() throws IOException {
        listener.close();
        if (dir != null) {
            Files.deleteIfExists(dir.resolve("s.sock"));
            Files.deleteIfExists(dir);
        }
    }
}
