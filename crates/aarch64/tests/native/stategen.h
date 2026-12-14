// The machine state a test starts from, derived from its 64-bit seed.
//
// `tests/native_vectors/stategen.rs` is the same generator in Rust, line for line: a vector
// stores only a seed, so the two must agree on every bit. Change both together, regenerate
// every vector file, and update the checksum both sides test (`runner --selfcheck`).
//
// Every floating-point step here is exact or a single correctly rounded IEEE operation
// (an integer conversion, one addition, one multiplication by a power of two), so the bits
// do not depend on the compiler or the host.

#include <stdint.h>
#include <string.h>

#define WINDOW 256

struct state {
    uint64_t x[31];
    uint64_t nzcv;
    uint8_t v[32][16];
};

static uint64_t rng_state;

// splitmix64.
static uint64_t next(void) {
    rng_state += 0x9e3779b97f4a7c15ull;
    uint64_t z = rng_state;
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

static uint64_t f64_bits(double value) {
    uint64_t bits;
    memcpy(&bits, &value, 8);
    return bits;
}

static uint32_t f32_bits(float value) {
    uint32_t bits;
    memcpy(&bits, &value, 4);
    return bits;
}

#define MANT64 0x000fffffffffffffull
#define MANT32 0x007fffffu

static const uint64_t INTS[] = {
    0, 1, 2, 0xffffffffffffffffull, 0xfffffffffffffffeull, 0x7f, 0x80, 0xff, 0x100, 0x7fff, 0x8000, 0xffff,
    0x10000, 0x7fffffff, 0x80000000ull, 0xffffffffull, 0x100000000ull, 0x7fffffffffffffffull,
    0x8000000000000000ull, 0xffffffff80000000ull, 0xffffffff7fffffffull, 0x5555555555555555ull,
    0xaaaaaaaaaaaaaaaaull, 0x0123456789abcdefull,
};
#define N_INTS 24

static const uint32_t INTS32[] = {
    0, 1, 2, 0xffffffffu, 0xfffffffeu, 0x7fffffffu, 0x80000000u, 0x7f, 0x80, 0xff, 0x7fff, 0x8000, 0xffff, 0x55555555u,
};
#define N_INTS32 14

// Doubles as bits; the generator gives each either sign.
static const uint64_t F64S[] = {
    0x0000000000000000ull, // 0
    0x3ff0000000000000ull, // 1
    0x3fe0000000000000ull, // 0.5
    0x3ff8000000000000ull, // 1.5
    0x4004000000000000ull, // 2.5
    0x7ff0000000000000ull, // infinity
    0x7ff8000000000000ull, // the default NaN
    0x7ff0000000000001ull, // a signalling NaN
    0x7ff4000000000000ull, // a signalling NaN
    0x0000000000000001ull, // the least denormal
    0x000fffffffffffffull, // the greatest denormal
    0x0010000000000000ull, // the least normal
    0x7fefffffffffffffull, // the greatest finite
    0x41e0000000000000ull, // 2^31
    0x41dfffffffc00000ull, // 2^31 - 1
    0x41dfffffffe00000ull, // 2^31 - 0.5
    0x41e0000000100000ull, // 2^31 + 0.5
    0x41f0000000000000ull, // 2^32
    0x41efffffffe00000ull, // 2^32 - 1
    0x41effffffff00000ull, // 2^32 - 0.5
    0x43e0000000000000ull, // 2^63
    0x43dfffffffffffffull, // the greatest below 2^63
    0x43f0000000000000ull, // 2^64
    0x43efffffffffffffull, // the greatest below 2^64
    0x40effc0000000000ull, // 65504, the greatest half
    0x40effe0000000000ull, // 65520, which rounds to a half infinity
    0x3f10000000000000ull, // 2^-14, the least normal half
    0x3e70000000000000ull, // 2^-24, the least denormal half
    0x3e60000000000000ull, // 2^-25, a tie with zero as a half
    0x47efffffe0000000ull, // the greatest single
    0x47effffff0000000ull, // a tie between it and a single infinity
    0x3810000000000000ull, // 2^-126, the least normal single
    0x36a0000000000000ull, // 2^-149, the least denormal single
    0x3690000000000000ull, // 2^-150, a tie with zero as a single
    0x3fb999999999999aull, // 0.1
    0x3fd5555555555555ull, // 1/3
    0x400921fb54442d18ull, // pi
    0x4340000000000000ull, // 2^53
    0x433fffffffffffffull, // 2^53 - 1
    0x4330000000000001ull, // 2^52 + 1
};
#define N_F64S 40

static const uint64_t LIMITS64[] = {
    0x41e0000000000000ull, // 2^31
    0x41f0000000000000ull, // 2^32
    0x43e0000000000000ull, // 2^63
    0x43f0000000000000ull, // 2^64
    0x40effe0000000000ull, // 65520
    0x47effffff0000000ull, // the single overflow tie
    0x4330000000000000ull, // 2^52
    0x3ff0000000000000ull, // 1
};

static const uint32_t F32S[] = {
    0x00000000u, // 0
    0x3f800000u, // 1
    0x3f000000u, // 0.5
    0x3fc00000u, // 1.5
    0x40200000u, // 2.5
    0x7f800000u, // infinity
    0x7fc00000u, // the default NaN
    0x7f800001u, // a signalling NaN
    0x7fa00000u, // a signalling NaN
    0x00000001u, // the least denormal
    0x007fffffu, // the greatest denormal
    0x00800000u, // the least normal
    0x7f7fffffu, // the greatest finite
    0x4f000000u, // 2^31
    0x4effffffu, // the greatest below 2^31
    0x4f800000u, // 2^32
    0x4f7fffffu, // the greatest below 2^32
    0x5f000000u, // 2^63
    0x5effffffu, // the greatest below 2^63
    0x5f800000u, // 2^64
    0x5f7fffffu, // the greatest below 2^64
    0x477fe000u, // 65504
    0x477ff000u, // 65520
    0x38800000u, // 2^-14
    0x33800000u, // 2^-24
    0x33000000u, // 2^-25
    0x3dcccccdu, // 0.1
    0x3eaaaaabu, // 1/3
    0x40490fdbu, // pi
    0x4b800000u, // 2^24
    0x4b7fffffu, // 2^24 - 1
    0x4b000001u, // 2^23 + 1
};
#define N_F32S 32

static const uint32_t LIMITS32[] = {
    0x4f000000u, // 2^31
    0x4f800000u, // 2^32
    0x5f000000u, // 2^63
    0x5f800000u, // 2^64
    0x477ff000u, // 65520
    0x4b000000u, // 2^23
    0x4b800000u, // 2^24
    0x3f800000u, // 1
};

static uint64_t pick_f64(void) {
    uint64_t a = next();
    uint64_t b = next();
    uint64_t sign = ((a >> 8) & 1) << 63;
    switch (a & 15) {
    case 0:
    case 1:
    case 2:
        return b;
    case 3:
        return F64S[b % N_F64S] ^ sign;
    case 4:
        return f64_bits((double)((int64_t)(b % 2049) - 1024));
    case 5:
        return f64_bits((double)((int64_t)(b % 2049) - 1024) + 0.5);
    case 6:
        return f64_bits((double)((int64_t)(b % 8193) - 4096) * 0.25);
    case 7:
        // A magnitude from 2^-4 to 2^67: the range conversions to integers care about.
        return sign | ((1019 + ((b >> 52) % 72)) << 52) | (b & MANT64);
    case 8: {
        uint64_t payload = b & MANT64;
        return sign | 0x7ff0000000000000ull | (payload == 0 ? 1 : payload);
    }
    case 9:
        return sign | (b & MANT64);
    case 10:
        return (LIMITS64[(b >> 8) & 7] + (b & 7) - 3) ^ sign;
    case 11:
        return sign | ((1015 + ((b >> 60) & 15)) << 52) | (b & MANT64);
    case 12:
        // A value a single holds exactly.
        return sign | ((897 + ((b >> 23) % 254)) << 52) | ((b & MANT32) << 29);
    case 13:
        // Halfway between two singles.
        return sign | ((897 + ((b >> 23) % 254)) << 52) | ((b & MANT32) << 29) | (1ull << 28);
    case 14:
        return f64_bits((double)(int64_t)b);
    default:
        return f64_bits((double)(uint32_t)b + 0.5) ^ sign;
    }
}

static uint32_t pick_f32(void) {
    uint64_t a = next();
    uint64_t b = next();
    uint32_t sign = (uint32_t)((a >> 8) & 1) << 31;
    uint32_t low = (uint32_t)b;
    switch (a & 15) {
    case 0:
    case 1:
    case 2:
        return low;
    case 3:
        return F32S[b % N_F32S] ^ sign;
    case 4:
        return f32_bits((float)((int32_t)(b % 2049) - 1024));
    case 5:
        return f32_bits((float)((int32_t)(b % 2049) - 1024) + 0.5f);
    case 6:
        return f32_bits((float)((int32_t)(b % 8193) - 4096) * 0.25f);
    case 7:
        return sign | ((123 + ((low >> 23) % 72)) << 23) | (low & MANT32);
    case 8: {
        uint32_t payload = low & MANT32;
        return sign | 0x7f800000u | (payload == 0 ? 1 : payload);
    }
    case 9:
        return sign | (low & MANT32);
    case 10:
        return (LIMITS32[(low >> 8) & 7] + (low & 7) - 3) ^ sign;
    case 11:
        return sign | ((119 + ((low >> 28) & 15)) << 23) | (low & MANT32);
    case 12:
        // A value a half holds exactly.
        return sign | ((113 + ((low >> 10) % 30)) << 23) | ((low & 0x3ff) << 13);
    case 13:
        // Halfway between two halves.
        return sign | ((113 + ((low >> 10) % 30)) << 23) | ((low & 0x3ff) << 13) | (1u << 12);
    case 14:
        return f32_bits((float)(int64_t)b);
    default:
        return f32_bits((float)(low >> 9) + 0.5f) ^ sign;
    }
}

static uint64_t pick_int(void) {
    uint64_t a = next();
    uint64_t b = next();
    switch (a & 15) {
    case 0:
    case 1:
    case 2:
    case 3:
    case 4:
        return b;
    case 5:
        return INTS[b % N_INTS];
    case 6:
        return 1ull << (b & 63);
    case 7:
        return (1ull << (b & 63)) - 1;
    case 8:
        return ~(1ull << (b & 63));
    case 9:
        return b & 0xff;
    case 10:
        return 0 - (b & 0xff);
    case 11:
        return b & 0xffffffffull;
    case 12:
        return (uint64_t)(int64_t)(int32_t)(uint32_t)b;
    case 13:
        // An interesting 32-bit value under upper bits a 32-bit instruction must ignore.
        return (b & 0xffffffff00000000ull) | INTS32[(b & 0xffff) % N_INTS32];
    case 14:
        return pick_f64();
    default:
        return (b << 32) | pick_f32();
    }
}

static void pick_v(uint64_t out[2]) {
    uint64_t a = next();
    switch (a & 7) {
    case 0:
    case 1:
        out[0] = pick_f64();
        out[1] = pick_f64();
        break;
    case 2:
    case 3: {
        uint64_t f0 = pick_f32(), f1 = pick_f32(), f2 = pick_f32(), f3 = pick_f32();
        out[0] = f0 | (f1 << 32);
        out[1] = f2 | (f3 << 32);
        break;
    }
    case 4:
        out[0] = next();
        out[1] = next();
        break;
    case 5: {
        // A single under bits a scalar instruction must ignore.
        uint64_t f0 = pick_f32();
        out[0] = f0 | (next() << 32);
        out[1] = next();
        break;
    }
    case 6:
        out[0] = pick_int();
        out[1] = pick_int();
        break;
    default:
        out[0] = pick_f64();
        out[1] = next();
        break;
    }
}

// Fills `state` and the `WINDOW` bytes of test memory from `seed`.
//
// One state in eight draws its general registers from a pool of three values, and one in
// eight its vector registers, so that operands are equal far more often than chance gives.
static void generate(uint64_t seed, struct state *state, uint8_t *memory) {
    rng_state = seed;
    uint64_t mode = next();
    uint64_t pool[3];
    for (int i = 0; i < 3; i++)
        pool[i] = pick_int();
    for (int i = 0; i < 31; i++) {
        uint64_t value = pick_int();
        uint64_t choice = next();
        state->x[i] = (mode & 7) == 0 ? pool[choice % 3] : value;
    }
    state->nzcv = (next() & 15) << 28;

    uint64_t vpool[3][2];
    for (int i = 0; i < 3; i++)
        pick_v(vpool[i]);
    for (int i = 0; i < 32; i++) {
        uint64_t value[2];
        pick_v(value);
        uint64_t choice = next();
        if (((mode >> 3) & 7) == 0) {
            value[0] = vpool[choice % 3][0];
            value[1] = vpool[choice % 3][1];
        }
        memcpy(state->v[i], value, 16);
    }

    for (int i = 0; i < WINDOW / 8; i++) {
        uint64_t value;
        switch (i & 3) {
        case 0:
            value = pick_int();
            break;
        case 1:
            value = pick_f64();
            break;
        case 2:
            value = next();
            break;
        default: {
            uint64_t f0 = pick_f32(), f1 = pick_f32();
            value = f0 | (f1 << 32);
            break;
        }
        }
        memcpy(memory + 8 * i, &value, 8);
    }
}
