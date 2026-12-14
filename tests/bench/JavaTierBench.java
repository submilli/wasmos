// What the dynamic-code->Cranelift translating tier and HotSpot C1/C2 do for OpenJDK on WasmOS
// (docs/arch.md §8.13 / §8.16, SUB-2574 / SUB-2575 / SUB-2717).
//
// Compile once with `javac` (inside WasmOS or on the host), then run under a release build of
// wasmos on an idle machine with the translating tier off and on, or with `-Xint`:
//
//     target/release/wasmos run --rm --network none -m 4g \
//       -v "$PWD/tests/bench:/bench" -w /bench ghcr.io/wasmos-pkgs/wasmos-java:v2-lts-jdk \
//       /usr/bin/javac JavaTierBench.java
//
//     for tier in off 100000; do
//       WASMOS_RV64_TIER=$tier target/release/wasmos run --rm --network none -m 4g \
//         -v "$PWD/tests/bench:/bench" -w /bench ghcr.io/wasmos-pkgs/wasmos-java:v2-lts-jre \
//         /usr/bin/java JavaTierBench
//     done
//
// Each line is a phase: its wall time, checksum value, and from `/proc/self/dyncall`
// (docs/abi.md §12.7) the dynamic-code instructions it ran, how many of them ran as translated native
// Cranelift regions, the regions translated for it, and the translation time. A phase prefix as
// the first argument runs only matching phases.
//
// Each phase runs on a dedicated joined Java thread so its `call_stub` frame returns to C++
// before `/proc/self/dyncall` is read, flushing exact per-phase dynamic-call counters.

import java.lang.management.ManagementFactory;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import java.util.function.LongSupplier;

public class JavaTierBench {
    private static final Path DYNCALL = Path.of("/proc/self/dyncall");
    private static volatile long sink;

    private static Map<String, Long> readCounts() {
        Map<String, Long> out = new LinkedHashMap<>();
        try {
            if (Files.exists(DYNCALL)) {
                for (String line : Files.readString(DYNCALL).trim().split("\n")) {
                    String[] parts = line.trim().split("\\s+");
                    if (parts.length == 2) {
                        out.put(parts[0], Long.parseLong(parts[1]));
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return out;
    }

    private static long delta(Map<String, Long> after, Map<String, Long> before, String key) {
        return after.getOrDefault(key, 0L) - before.getOrDefault(key, 0L);
    }

    static long fib(int n) {
        return n < 2 ? n : fib(n - 1) + fib(n - 2);
    }

    static long arithLoop(int n) {
        long s = 0x123456789abcdef0L;
        for (int i = 0; i < n; i++) {
            s = (s * 6364136223846793005L) + i + 1442695040888963407L;
            s ^= (s >>> 29);
        }
        return s;
    }

    static long sortInts(int len, int rounds) {
        int[] base = new int[len];
        for (int i = 0; i < len; i++) {
            base[i] = (int) ((i * 7919L + 104729L) % 1_000_003L);
        }
        long checksum = 0;
        for (int r = 0; r < rounds; r++) {
            int[] copy = base.clone();
            Arrays.sort(copy);
            checksum += copy[1000 + r];
        }
        return checksum;
    }

    static final class Node {
        final Node left;
        final Node right;
        final int val;

        Node(Node left, Node right, int val) {
            this.left = left;
            this.right = right;
            this.val = val;
        }

        int check() {
            return left == null ? val : val + left.check() - right.check();
        }
    }

    static Node makeTree(int depth, int seed) {
        if (depth == 0) {
            return new Node(null, null, seed);
        }
        return new Node(makeTree(depth - 1, seed + 1), makeTree(depth - 1, seed + 2), seed);
    }

    static long binaryTrees(int maxDepth, int iterations) {
        long acc = 0;
        for (int i = 0; i < iterations; i++) {
            acc += makeTree(maxDepth, i & 15).check();
        }
        return acc;
    }

    static long stringJsonParse(int rounds) {
        StringBuilder sb = new StringBuilder();
        sb.append("{\"items\":[");
        for (int i = 0; i < 32; i++) {
            if (i > 0) sb.append(',');
            sb.append("{\"id\":").append(i).append(",\"tag\":\"item_").append(i * 17).append("\"}");
        }
        sb.append("]}");
        String payload = sb.toString();

        long sum = 0;
        for (int r = 0; r < rounds; r++) {
            int idx = 0;
            while ((idx = payload.indexOf("\"id\":", idx)) >= 0) {
                idx += 5;
                int val = 0;
                while (idx < payload.length()) {
                    char c = payload.charAt(idx);
                    if (c < '0' || c > '9') break;
                    val = val * 10 + (c - '0');
                    idx++;
                }
                sum += val;
            }
        }
        return sum;
    }

    private static long runInJoinedThread(LongSupplier fn) throws InterruptedException {
        AtomicLong out = new AtomicLong();
        AtomicLong errFlag = new AtomicLong();
        final Throwable[] failure = new Throwable[1];
        Thread t = new Thread(() -> {
            try {
                out.set(fn.getAsLong());
            } catch (Throwable ex) {
                failure[0] = ex;
                errFlag.set(1);
            }
        }, "bench-phase");
        t.start();
        t.join();
        if (errFlag.get() != 0) {
            throw new RuntimeException("phase failed", failure[0]);
        }
        return out.get();
    }

    private static double runBatchInJoinedThread(LongSupplier fn, int count) throws InterruptedException {
        AtomicLong elapsedNs = new AtomicLong();
        AtomicLong errFlag = new AtomicLong();
        final Throwable[] failure = new Throwable[1];
        Thread t = new Thread(() -> {
            try {
                long t0 = System.nanoTime();
                long acc = 0;
                for (int i = 0; i < count; i++) {
                    acc ^= fn.getAsLong();
                }
                sink = acc;
                elapsedNs.set(System.nanoTime() - t0);
            } catch (Throwable ex) {
                failure[0] = ex;
                errFlag.set(1);
            }
        }, "bench-steady");
        t.start();
        t.join();
        if (errFlag.get() != 0) {
            throw new RuntimeException("steady phase failed", failure[0]);
        }
        return elapsedNs.get() / 1_000_000.0 / count;
    }

    public static void main(String[] args) throws Exception {
        boolean coldOnly = false;
        String only = null;
        for (String arg : args) {
            if ("--cold-only".equals(arg)) {
                coldOnly = true;
            } else if (only == null) {
                only = arg;
            }
        }
        long uptimeMs = ManagementFactory.getRuntimeMXBean().getUptime();

        runInJoinedThread(() -> 0L);
        Map<String, Long> before = readCounts();
        System.out.printf("vm: %s (%s)%n",
            System.getProperty("java.vm.name"),
            System.getProperty("java.vm.info"));
        System.out.printf("start-up: %d ms jvm uptime, %s%n", uptimeMs, before);

        Map<String, LongSupplier> phases = new LinkedHashMap<>();
        phases.put("fib(34)", () -> fib(34));
        phases.put("loop 1e7", () -> arithLoop(10_000_000));
        phases.put("sort 2e5 x3", () -> sortInts(200_000, 3));
        phases.put("trees d12 x200", () -> binaryTrees(12, 200));
        phases.put("json-scan x15000", () -> stringJsonParse(15_000));

        for (Map.Entry<String, LongSupplier> entry : phases.entrySet()) {
            String name = entry.getKey();
            if (only != null && !name.startsWith(only)) {
                continue;
            }
            long t0 = System.nanoTime();
            long value = runInJoinedThread(entry.getValue());
            double ms = (System.nanoTime() - t0) / 1_000_000.0;
            Map<String, Long> after = readCounts();
            long insts = delta(after, before, "instructions");
            long trans = delta(after, before, "translated");
            long regions = delta(after, before, "regions");
            long regionCalls = delta(after, before, "region_calls");
            long transUs = delta(after, before, "translate_us");
            long entries = delta(after, before, "entries");
            long callouts = delta(after, before, "callouts");
            double pct = insts > 0 ? (100.0 * trans / insts) : 0.0;
            System.out.printf(
                "%s: %.1f ms, value %d, %.1f M instructions (%.0f%% translated), %d regions, %d region calls, %.1f ms translating, %d entries, %d callouts%n",
                name, ms, value, insts / 1e6, pct, regions, regionCalls, transUs / 1000.0, entries, callouts
            );
            before = after;
        }

        if (!coldOnly) {
            final int warmup = 15;
            final int steady = 5;
            System.out.printf("steady-state (%d warmup, avg of %d):%n", warmup, steady);
            for (Map.Entry<String, LongSupplier> entry : phases.entrySet()) {
                String name = entry.getKey();
                if (only != null && !name.startsWith(only)) {
                    continue;
                }
                LongSupplier fn = entry.getValue();
                runBatchInJoinedThread(fn, warmup);
                Map<String, Long> sBefore = readCounts();
                double avgMs = runBatchInJoinedThread(fn, steady);
                Map<String, Long> sAfter = readCounts();
                long insts = delta(sAfter, sBefore, "instructions") / steady;
                long trans = delta(sAfter, sBefore, "translated") / steady;
                long regions = delta(sAfter, sBefore, "regions");
                long regionCalls = delta(sAfter, sBefore, "region_calls") / steady;
                long transUs = delta(sAfter, sBefore, "translate_us");
                long callouts = delta(sAfter, sBefore, "callouts") / steady;
                double pct = insts > 0 ? (100.0 * trans / insts) : 0.0;
                System.out.printf(
                    "  %s: %.1f ms/iter, %.1f M instructions (%.1f%% translated), +%d regions, %d region calls/iter, %.1f ms translating, %d callouts/iter%n",
                    name, avgMs, insts / 1e6, pct, regions, regionCalls, transUs / 1000.0, callouts
                );
            }
        }
    }
}
