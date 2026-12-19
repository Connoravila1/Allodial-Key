// Random and edge-heavy contexts and messages: the validators must never
// crash, and every valid input must pass check_pages().
//   ./fuzz_message ITERATIONS SEED
#include "common.h"

static uint64_t st;
static uint64_t rnd(void)
{
    uint64_t z = (st += 0x9e3779b97f4a7c15ull);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ull;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebull;
    return z ^ (z >> 31);
}

static char pick(void)
{
    static const char wide[] = "WMmw@%";
    static const char narrow[] = "il.,:;'!|";
    switch (rnd() % 8) {
    case 0:
        return ' ';
    case 1:
        return wide[rnd() % (sizeof(wide) - 1)];
    case 2:
        return narrow[rnd() % (sizeof(narrow) - 1)];
    case 3:
        return rnd() % 64 ? (char)(0x20 + rnd() % 95) : (char)(rnd() % 256); // now and then, any byte
    default:
        return (char)(0x20 + rnd() % 95);
    }
}

int main(int argc, char** argv)
{
    const unsigned long iters = argc > 1 ? strtoul(argv[1], NULL, 10) : 100000;
    st = argc > 2 ? strtoull(argv[2], NULL, 10) : 1;
    static const char ctxchars[] = "abcdefghijklmnopqrstuvwxyz0123456789._:/@-mw";
    unsigned long valid = 0, pages = 0, refused = 0;
    for (unsigned long it = 0; it < iters; ++it) {
        char ctx[80], msg[AUTH_MESSAGE_MAX_LEN + 8];
        const size_t cl = rnd() % 16 ? 1 + rnd() % 64 : rnd() % 67;
        for (size_t i = 0; i < cl; ++i) {
            ctx[i] = rnd() % 400 ? ctxchars[rnd() % (sizeof(ctxchars) - 1)] : (char)(rnd() % 256);
        }
        size_t ml;
        switch (rnd() % 4) {
        case 0:
            ml = rnd() % 16;
            break;
        case 1:
            ml = AUTH_MESSAGE_MAX_LEN - 4 + rnd() % 8;
            break;
        default:
            ml = rnd() % (AUTH_MESSAGE_MAX_LEN + 4);
        }
        // Repair most double spaces and edge spaces so many inputs are valid
        for (size_t i = 0; i < ml; ++i) {
            msg[i] = pick();
            if (rnd() % 4 && msg[i] == ' ' && (i == 0 || msg[i - 1] == ' ')) {
                msg[i] = 'x';
            }
        }
        if (ml && rnd() % 4 && msg[ml - 1] == ' ') {
            msg[ml - 1] = 'y';
        }
        const uint32_t wallet = rnd() % 3 ? (uint32_t)(rnd() % 4) : (uint32_t)(rnd() & AUTH_INDEX_MAX);
        const uint32_t generation = rnd() % 2 ? (uint32_t)(rnd() % 4) : (uint32_t)(rnd() & AUTH_INDEX_MAX);
        const auth_req_kind_t kind = (auth_req_kind_t)(rnd() % 5);
        static const uint8_t hash[32] = { 0xde, 0xad, 0xbe, 0xef };
        // Exact-size heap copies so ASan catches any read past the end
        char* c = malloc(cl ? cl : 1);
        char* m = malloc(ml ? ml : 1);
        memcpy(c, ctx, cl);
        memcpy(m, msg, ml);
        auth_request_t r = { .kind = kind,
            .wallet = wallet,
            .generation = generation,
            .context = c,
            .context_len = cl,
            .message = m,
            .message_len = ml,
            .hash = hash };
        // Now and then a key set, m of n signers in a random order, some of them (or by mistake other slots) old
        if (rnd() % 3 == 0) {
            const unsigned n = 1 + rnd() % AUTH_SLOTS_MAX;
            const unsigned t = n > 1 ? 1 + rnd() % n : 1;
            r.slots = (uint8_t)n;
            r.threshold = (uint8_t)t;
            uint8_t order[AUTH_SLOTS_MAX];
            for (unsigned i = 0; i < n; ++i) {
                order[i] = (uint8_t)(i + 1);
            }
            for (unsigned i = n; i > 1; --i) {
                const unsigned j = rnd() % i, x = order[i - 1];
                order[i - 1] = order[j];
                order[j] = (uint8_t)x;
            }
            r.signer_count = (uint8_t)(rnd() % 20 ? t : rnd() % 17);
            memcpy(r.signers, order, n < r.signer_count ? n : r.signer_count);
            r.old = 0;
            for (unsigned i = 0; i < r.signer_count && i < n && rnd() % 3; ++i) {
                r.old = (uint16_t)(r.old | (1u << (order[i] - 1))); // mostly old seeds are signers
            }
            if (rnd() % 16 == 0) {
                r.old = (uint16_t)rnd(); // and now and then any slots
            }
        }
        const int cok = auth_context_valid(c, cl), mok = auth_message_valid(m, ml);
        if ((kind > AUTH_REQ_REPLACE || cok) && (kind != AUTH_REQ_SIGN || mok)) {
            ++valid;
            const size_t np = check_pages(&r, 0);
            pages += np;
            refused += np == 0;
        } else {
            (void)auth_pages_count(&r); // must not crash on invalid input either
        }
        free(c);
        free(m);
    }
    printf("iterations %lu valid %lu refused %lu pages %lu\n", iters, valid, refused, pages);
    return 0;
}
