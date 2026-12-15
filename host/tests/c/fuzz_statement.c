// Mutation fuzzer for the statement parser and page text (no libFuzzer
// needed).  Starts from seed statements given as hex lines on stdin, applies
// random byte-level and structure-aware mutations, and checks invariants on
// every input under AddressSanitizer/UBSan:
//   * the parser never reads outside the input (ASan: exact-size buffers)
//   * if it accepts, every page renders untruncated, bodies <= 94 chars,
//     printable ASCII plus newlines only
//   * if it accepts, the input is canonical: re-parsing any strict prefix fails
// Usage: fuzz_statement <iterations> <seed> < seeds.hex

#include "../../../main/authority_pages.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t rng_state;
static uint64_t rnd(void)
{
    // splitmix64
    uint64_t z = (rng_state += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

static const uint8_t interesting[] = { 0x00, 0x01, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1f, 0x20, 0x3f, 0x40, 0x5f,
    0x60, 0x7f, 0x80, 0x9f, 0xa0, 0xbf, 0xc0, 0xdf, 0xe0, 0xf4, 0xf5, 0xf6, 0xf7, 0xfa, 0xfb, 0xff, ' ', '"', '\\',
    '\n', 'a', 'z', '0', '9', '.', '@', 'A', ':' };

static size_t mutate(uint8_t* buf, size_t len, size_t cap)
{
    const int nmut = 1 + (int)(rnd() % 4);
    for (int m = 0; m < nmut; ++m) {
        const uint64_t r = rnd() % 9;
        if (len == 0) {
            buf[0] = (uint8_t)rnd();
            len = 1;
            continue;
        }
        const size_t pos = rnd() % len;
        switch (r) {
        case 0: // flip a bit
            buf[pos] ^= (uint8_t)(1u << (rnd() % 8));
            break;
        case 1: // random byte
            buf[pos] = (uint8_t)rnd();
            break;
        case 2: // interesting byte
            buf[pos] = interesting[rnd() % sizeof(interesting)];
            break;
        case 3: // delete a run
        {
            const size_t n = 1 + rnd() % 4;
            if (pos + n <= len) {
                memmove(buf + pos, buf + pos + n, len - pos - n);
                len -= n;
            }
            break;
        }
        case 4: // insert a byte
            if (len < cap) {
                memmove(buf + pos + 1, buf + pos, len - pos);
                buf[pos] = interesting[rnd() % sizeof(interesting)];
                ++len;
            }
            break;
        case 5: // truncate
            len = pos;
            break;
        case 6: // duplicate a run
        {
            const size_t n = 1 + rnd() % 16;
            if (pos + n <= len && len + n <= cap) {
                memmove(buf + pos + n, buf + pos, len - pos);
                len += n;
            }
            break;
        }
        case 7: // increment/decrement (lengths, keys, counts)
            buf[pos] = (uint8_t)(buf[pos] + ((rnd() & 1) ? 1 : -1));
            break;
        default: // extend with random bytes
        {
            const size_t n = 1 + rnd() % 8;
            for (size_t i = 0; i < n && len < cap; ++i) {
                buf[len++] = (uint8_t)rnd();
            }
        }
        }
    }
    return len;
}

static unsigned long accepted, rejected;

static void check(const uint8_t* in, size_t len)
{
    uint8_t* exact = malloc(len ? len : 1);
    memcpy(exact, in, len);
    auth_statement_t s;
    const char* err = auth_statement_parse(exact, len, true, &s);
    if (err) {
        ++rejected;
        free(exact);
        return;
    }
    ++accepted;

    const uint8_t hash[32] = { 0 };
    const size_t n = auth_pages_count(&s);
    if (n < 2 || !auth_pages_displayable(&s)) {
        abort();
    }
    for (size_t i = 0; i < n; ++i) {
        char title[AUTH_PAGE_TITLE_MAX + 1];
        char body[AUTH_PAGE_BODY_MAX + 1];
        if (!auth_page(&s, hash, i, title, sizeof(title), body, sizeof(body))) {
            abort();
        }
        const size_t bl = strlen(body);
        if (bl >= AUTH_PAGE_BODY_MAX || !auth_text_fits(body, bl)) {
            fprintf(stderr, "page does not fit (%zu): %s\n", bl, body);
            abort();
        }
        for (size_t j = 0; j < bl; ++j) {
            if (!(body[j] == '\n' || (body[j] >= 0x20 && body[j] <= 0x7e))) {
                abort();
            }
        }
    }
    // Canonical: no strict prefix may parse
    for (size_t cut = 0; cut < len; ++cut) {
        auth_statement_t t;
        uint8_t* pre = malloc(cut ? cut : 1);
        memcpy(pre, exact, cut);
        if (!auth_statement_parse(pre, cut, true, &t)) {
            fprintf(stderr, "prefix %zu of accepted statement also parses\n", cut);
            abort();
        }
        free(pre);
    }
    free(exact);
}

int main(int argc, char** argv)
{
    const unsigned long iters = argc > 1 ? strtoul(argv[1], NULL, 10) : 100000;
    rng_state = argc > 2 ? strtoull(argv[2], NULL, 10) : 1;

    static uint8_t seeds[64][AUTH_MAX_STATEMENT_LEN];
    static size_t seedlen[64];
    size_t nseeds = 0;
    static char line[8192];
    while (nseeds < 64 && fgets(line, sizeof(line), stdin)) {
        size_t n = strcspn(line, "\r\n");
        if (n == 0 || n % 2 || n / 2 > AUTH_MAX_STATEMENT_LEN) {
            continue;
        }
        for (size_t i = 0; i < n / 2; ++i) {
            unsigned v;
            sscanf(line + 2 * i, "%2x", &v);
            seeds[nseeds][i] = (uint8_t)v;
        }
        seedlen[nseeds++] = n / 2;
    }
    if (!nseeds) {
        fprintf(stderr, "no seeds\n");
        return 2;
    }

    static uint8_t buf[AUTH_MAX_STATEMENT_LEN + 64];
    for (unsigned long it = 0; it < iters; ++it) {
        const size_t k = rnd() % nseeds;
        memcpy(buf, seeds[k], seedlen[k]);
        size_t len = mutate(buf, seedlen[k], sizeof(buf));
        check(buf, len);
        // sometimes keep mutating the same input deeper
        for (int d = 0; d < 3 && (rnd() & 1); ++d) {
            len = mutate(buf, len, sizeof(buf));
            check(buf, len);
        }
    }
    printf("iterations %lu accepted %lu rejected %lu\n", iters, accepted, rejected);
    return 0;
}
