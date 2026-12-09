// Run by tests/java/check.py under the kernel: host file I/O, C1/C2 implicit null-check fault
// recovery, threads, a child JVM process, and HTTP over loopback.

import com.sun.net.httpserver.HttpServer;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public class Demo {
    static final class Box {
        final int value;
        Box(int v) { this.value = v; }
    }

    static int readBox(Box b) {
        return b.value + 1;
    }

    public static void main(String[] args) throws Exception {
        if (args.length > 0 && "--child".equals(args[0])) {
            System.out.print("child ok");
            return;
        }

        String input = Files.readString(Path.of("/work/input.txt"), StandardCharsets.UTF_8);
        System.out.println("file: \"" + input.replace("\n", "\\n") + "\"");

        // Warm up readBox so HotSpot compiles it to RV64 machine code, then exercise implicit NPE.
        Box valid = new Box(41);
        long acc = 0;
        for (int i = 0; i < 40_000; i++) {
            acc += readBox(valid);
        }
        int caught = 0;
        for (int i = 0; i < 10; i++) {
            try {
                acc += readBox(null);
            } catch (NullPointerException expected) {
                caught++;
            }
        }
        if (acc != 40_000L * 42L) {
            throw new RuntimeException("unexpected acc: " + acc);
        }
        System.out.println("implicit npe: caught " + caught);

        ExecutorService pool = Executors.newFixedThreadPool(4);
        long[] results = new long[4];
        @SuppressWarnings("unchecked")
        Future<Long>[] futures = new Future[4];
        for (int t = 0; t < 4; t++) {
            final int base = (t + 1) * 25_000;
            futures[t] = pool.submit((Callable<Long>) () -> {
                long n = 0;
                for (int i = 0; i < base; i++) {
                    n++;
                }
                return n;
            });
        }
        for (int t = 0; t < 4; t++) {
            results[t] = futures[t].get();
        }
        pool.shutdown();
        System.out.println("threads: " + Arrays.toString(results));

        Process child = new ProcessBuilder("/usr/bin/java", "-Xint", "Demo", "--child").start();
        String childOut;
        try (InputStream in = child.getInputStream()) {
            childOut = new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
        int rc = child.waitFor();
        if (rc != 0) {
            throw new RuntimeException("child exited with " + rc);
        }
        System.out.println("child process: \"" + childOut + "\"");

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/ping", ex -> {
            byte[] body = ("hello " + ex.getRequestMethod() + " " + ex.getRequestURI().getPath())
                .getBytes(StandardCharsets.UTF_8);
            ex.sendResponseHeaders(200, body.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            HttpResponse<String> resp = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/ping")).GET().build(),
                HttpResponse.BodyHandlers.ofString()
            );
            System.out.println("http: " + resp.statusCode() + " \"" + resp.body() + "\"");
        } finally {
            server.stop(0);
        }
    }
}
