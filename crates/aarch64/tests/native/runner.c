// The native oracle: runs every test of one suite on this machine's processor and writes
// what each one changed as a vector file (`README.md` describes the format).
//
//   runner <tests.in> <vectors.a64v> <report.txt>
//   runner --selfcheck
//
// It is linked with `tramp.S` and the stubs `gen.py` generated for the suite. A test that
// raises a signal, that does not give the same result twice, or that writes test memory
// outside the window is left out of the vector file (as a one-byte "skipped" record, so the
// seeds of the tests after it stay the same) and named in the report.

#include <setjmp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <unistd.h>

#include "stategen.h"

// Test memory: one page with nothing mapped on either side. A test may touch the `WINDOW`
// bytes at `WINDOW_ADDR`; the rest of the page stays zero.
#define MAP_ADDR 0x700000000ull
#define PAGE 0x4000ull
#define PAGE_ADDR (MAP_ADDR + PAGE)
#define WINDOW_ADDR (PAGE_ADDR + 0x2000)

#define MAX_WORDS 4
#define FILE_HEADER 20

// The registers the trampoline keeps for itself: x16, x17, x18, x29, x30.
#define OWN_MASK 0x60070000u

extern void a64_run(struct state *state, const void *stub);
extern const uint32_t a64_stubs[];

static sigjmp_buf escape;
static volatile sig_atomic_t in_test;
static uint64_t host_fpcr;

static void on_signal(int signal_number) {
    if (!in_test)
        _exit(70);
    siglongjmp(escape, signal_number);
}

struct buffer {
    uint8_t *bytes;
    size_t len, cap;
};

static void put(struct buffer *out, const void *bytes, size_t len) {
    if (out->len + len > out->cap) {
        out->cap = (out->cap + len) * 2;
        out->bytes = realloc(out->bytes, out->cap);
        if (!out->bytes)
            exit(71);
    }
    memcpy(out->bytes + out->len, bytes, len);
    out->len += len;
}

static void put8(struct buffer *out, uint8_t byte) { put(out, &byte, 1); }

// The lengths a general register's value is stored in, by the code in bits 7..5 of its tag.
static const uint8_t X_LEN[7] = {0, 1, 2, 3, 4, 5, 8};
// The same for a vector register.
static const uint8_t V_LEN[5] = {0, 2, 4, 8, 16};

static size_t significant(const uint8_t *bytes, size_t len) {
    while (len > 0 && bytes[len - 1] == 0)
        len--;
    return len;
}

static void put_value(struct buffer *out, unsigned reg, const uint8_t *bytes, size_t len, const uint8_t *lens, unsigned codes) {
    size_t need = significant(bytes, len);
    unsigned code = 0;
    while (code + 1 < codes && lens[code] < need)
        code++;
    put8(out, (uint8_t)(reg | (code << 5)));
    put(out, bytes, lens[code]);
}

// Runs the stub once from `init` and `memory`. Returns the signal it raised, or 0.
static int run_once(const struct state *init, const uint8_t *memory, const void *stub, struct state *after, uint8_t *memory_after) {
    memcpy((void *)WINDOW_ADDR, memory, WINDOW);
    *after = *init;
    int raised = sigsetjmp(escape, 1);
    if (raised != 0) {
        in_test = 0;
        __asm__ volatile("msr fpcr, %0" : : "r"(host_fpcr));
        return raised;
    }
    in_test = 1;
    a64_run(after, stub);
    in_test = 0;
    memcpy(memory_after, (void *)WINDOW_ADDR, WINDOW);
    return 0;
}

// Whether anything on the page outside the window is no longer zero; zeroes it again.
static int outside_window_dirty(void) {
    const uint8_t *page = (const uint8_t *)PAGE_ADDR;
    int dirty = 0;
    for (size_t at = 0; at < PAGE; at++) {
        if (page[at] != 0 && (at < 0x2000 || at >= 0x2000 + WINDOW))
            dirty = 1;
    }
    if (dirty)
        memset((void *)PAGE_ADDR, 0, PAGE);
    return dirty;
}

static void put_result(struct buffer *out, size_t header_at, const struct state *init, const uint8_t *memory, const struct state *after, const uint8_t *memory_after) {
    uint8_t header = out->bytes[header_at];

    unsigned changed = 0;
    for (unsigned reg = 0; reg < 31; reg++) {
        if (init->x[reg] != after->x[reg])
            changed++;
    }
    if (changed != 0) {
        header |= 0x08;
        put8(out, (uint8_t)changed);
        for (unsigned reg = 0; reg < 31; reg++) {
            if (init->x[reg] != after->x[reg])
                put_value(out, reg, (const uint8_t *)&after->x[reg], 8, X_LEN, 7);
        }
    }

    if (init->nzcv != after->nzcv) {
        header |= 0x10;
        put8(out, (uint8_t)(after->nzcv >> 28));
    }

    changed = 0;
    for (unsigned reg = 0; reg < 32; reg++) {
        if (memcmp(init->v[reg], after->v[reg], 16) != 0)
            changed++;
    }
    if (changed != 0) {
        header |= 0x20;
        put8(out, (uint8_t)changed);
        for (unsigned reg = 0; reg < 32; reg++) {
            if (memcmp(init->v[reg], after->v[reg], 16) != 0)
                put_value(out, reg, after->v[reg], 16, V_LEN, 5);
        }
    }

    // Changed memory, as runs of bytes: offset in the window, length less one, the bytes.
    unsigned runs = 0;
    size_t runs_at = out->len;
    for (size_t at = 0; at < WINDOW;) {
        if (memory[at] == memory_after[at]) {
            at++;
            continue;
        }
        size_t end = at;
        while (end < WINDOW && memory[end] != memory_after[end])
            end++;
        if (runs == 0)
            put8(out, 0);
        runs++;
        put8(out, (uint8_t)at);
        put8(out, (uint8_t)(end - at - 1));
        put(out, memory_after + at, end - at);
        at = end;
    }
    if (runs != 0) {
        header |= 0x40;
        out->bytes[runs_at] = (uint8_t)runs;
    }
    out->bytes[header_at] = header;
}

static uint64_t read_le(const uint8_t *bytes, size_t len) {
    uint64_t value = 0;
    for (size_t i = 0; i < len; i++)
        value |= (uint64_t)bytes[i] << (8 * i);
    return value;
}

// A checksum of the states of the first seeds, for `tests/native_vectors` to compare its own
// generator with.
static int selfcheck(void) {
    uint64_t hash = 0xcbf29ce484222325ull;
    for (uint64_t seed = 0; seed < 4096; seed++) {
        struct state state;
        uint8_t memory[WINDOW];
        memset(&state, 0, sizeof state);
        generate(seed * 0x9e3779b97f4a7c15ull, &state, memory);
        const uint8_t *bytes = (const uint8_t *)&state;
        for (size_t i = 0; i < sizeof state; i++)
            hash = (hash ^ bytes[i]) * 0x100000001b3ull;
        for (size_t i = 0; i < WINDOW; i++)
            hash = (hash ^ memory[i]) * 0x100000001b3ull;
    }
    printf("%016llx\n", (unsigned long long)hash);
    return 0;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "--selfcheck") == 0)
        return selfcheck();
    if (argc != 4) {
        fprintf(stderr, "usage: runner <tests.in> <vectors.a64v> <report.txt>\n");
        return 64;
    }

    FILE *in_file = fopen(argv[1], "rb");
    if (!in_file) {
        perror(argv[1]);
        return 66;
    }
    fseek(in_file, 0, SEEK_END);
    size_t in_len = (size_t)ftell(in_file);
    rewind(in_file);
    uint8_t *in = malloc(in_len);
    if (!in || fread(in, 1, in_len, in_file) != in_len || in_len < FILE_HEADER || memcmp(in, "A64V", 4) != 0) {
        fprintf(stderr, "%s: not a test file\n", argv[1]);
        return 65;
    }
    fclose(in_file);
    uint64_t base_seed = read_le(in + 8, 8);
    uint32_t count = (uint32_t)read_le(in + 16, 4);

    // Three pages; only the middle one is accessible, so a stray access traps.
    void *mapped = mmap((void *)MAP_ADDR, 3 * PAGE, PROT_NONE, MAP_PRIVATE | MAP_ANON | MAP_FIXED, -1, 0);
    if (mapped != (void *)MAP_ADDR || mprotect((void *)PAGE_ADDR, PAGE, PROT_READ | PROT_WRITE) != 0) {
        perror("mmap");
        return 71;
    }

    __asm__ volatile("mrs %0, fpcr" : "=r"(host_fpcr));
    struct sigaction action;
    memset(&action, 0, sizeof action);
    action.sa_handler = on_signal;
    sigemptyset(&action.sa_mask);
    int signals[] = {SIGILL, SIGSEGV, SIGBUS, SIGTRAP, SIGFPE, SIGSYS};
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; i++)
        sigaction(signals[i], &action, NULL);

    FILE *report = fopen(argv[3], "w");
    if (!report) {
        perror(argv[3]);
        return 73;
    }

    struct buffer out = {0};
    put(&out, in, FILE_HEADER);
    size_t at = FILE_HEADER;
    size_t stub_word = 0;
    unsigned skipped = 0;
    for (uint32_t index = 0; index < count; index++) {
        size_t record_at = at;
        if (at >= in_len)
            return 65;
        uint8_t header = in[at++];
        unsigned words = (header & 3) + 1u;
        const uint8_t *word_bytes = in + at;
        at += 4 * words;

        static struct state init, first, second;
        static uint8_t memory[WINDOW], memory_first[WINDOW], memory_second[WINDOW];
        memset(&init, 0, sizeof init);
        generate(base_seed + index, &init, memory);
        // The trampoline neither loads nor stores its own registers.
        for (unsigned reg = 0; reg < 31; reg++) {
            if (OWN_MASK >> reg & 1)
                init.x[reg] = 0;
        }
        if (header & 4) {
            uint8_t counts = in[at++];
            unsigned overrides = counts & 0x7f;
            for (unsigned i = 0; i < overrides; i++) {
                uint8_t tag = in[at++];
                unsigned reg = tag & 31, code = tag >> 5;
                if (code == 7) {
                    // The eight bytes of test memory at an offset in the window.
                    init.x[reg] = read_le(memory + in[at++], 8);
                } else {
                    init.x[reg] = read_le(in + at, X_LEN[code]);
                    at += X_LEN[code];
                }
            }
            // Bit 7 of the count: vector registers follow.
            unsigned vectors = counts & 0x80 ? in[at++] : 0;
            for (unsigned i = 0; i < vectors; i++) {
                uint8_t tag = in[at++];
                unsigned reg = tag & 31, len = V_LEN[(tag >> 5) % 5];
                memset(init.v[reg], 0, 16);
                memcpy(init.v[reg], in + at, len);
                at += len;
            }
        }
        if (at > in_len)
            return 65;

        const void *stub = a64_stubs + stub_word;
        stub_word += words + 1;

        if (header & 8) {
            // A word the decoder rejects. If the processor refuses it too, that is the
            // record: the words, and nothing else.
            int raised = run_once(&init, memory, stub, &first, memory_first);
            outside_window_dirty();
            if (raised == SIGILL) {
                put8(&out, (uint8_t)(0xc0 | (words - 1)));
                put(&out, word_bytes, 4 * words);
            } else {
                fprintf(report, "accepted %u %d", index, raised);
                for (unsigned i = 0; i < words; i++)
                    fprintf(report, " %08x", (unsigned)read_le(word_bytes + 4 * i, 4));
                fprintf(report, "\n");
                put8(&out, 0x80);
                skipped++;
            }
            continue;
        }

        // Twice, and again while the two differ: an exclusive store may fail for reasons
        // of the machine's own.
        int raised = 0, stable = 0, dirty = 0;
        for (int attempt = 0; attempt < 8 && !stable && !raised; attempt++) {
            raised = run_once(&init, memory, stub, &first, memory_first);
            dirty |= outside_window_dirty();
            if (raised)
                break;
            raised = run_once(&init, memory, stub, &second, memory_second);
            dirty |= outside_window_dirty();
            stable = !raised && memcmp(&first, &second, sizeof first) == 0 && memcmp(memory_first, memory_second, WINDOW) == 0;
        }

        const char *why = raised ? "trap" : dirty ? "outside" : !stable ? "unstable" : NULL;
        if (why) {
            fprintf(report, "%s %u %d", why, index, raised);
            for (unsigned i = 0; i < words; i++)
                fprintf(report, " %08x", (unsigned)read_le(word_bytes + 4 * i, 4));
            fprintf(report, "\n");
            put8(&out, 0x80);
            skipped++;
            continue;
        }
        size_t header_at = out.len;
        put(&out, in + record_at, at - record_at);
        put_result(&out, header_at, &init, memory, &first, memory_first);
    }
    fclose(report);

    FILE *out_file = fopen(argv[2], "wb");
    if (!out_file || fwrite(out.bytes, 1, out.len, out_file) != out.len || fclose(out_file) != 0) {
        perror(argv[2]);
        return 73;
    }
    fprintf(stderr, "%u tests, %u skipped, %zu bytes\n", count, skipped, out.len);
    return 0;
}
