// Lines of "<kind> <wallet> <generation> <context hex> <message hex> [<n1> <n2> [<slots> <threshold> <slot> <signers> [<old>]]]" in
// (hex "-" for none); one JSON object per line out:
//   {"ctx_ok":..,"msg_ok":..,"pages":[[title, body], ...] or null (invalid or refused)}
// kind: 0 share key, 1 sign, 2 replace, 3 watch-only, 4 everyday, 5 sign-up, 6 chain, 7 contact, 8 swap
// slots/threshold: the key set (n, m); slot: the seed asked for or replaced; signers: slots that sign, comma-separated
// ("-" for none); old: the slots whose old seed signs (or, for a share-key, whose old seed's key is shared), the same way
// The message field is the challenge (16 bytes) for a sign-up and the address for a contact ("-": remove it);
// n1 is the series (chain) or the sequence (contact, swap), n2 the chain length.
#include "common.h"

int main(void)
{
    static char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        char* f[12];
        for (int i = 0; i < 12; ++i) {
            f[i] = strtok(i ? NULL : line, " \r\n");
            if (!f[i] && i < 5) {
                abort();
            }
        }
        const unsigned long n1 = f[5] ? strtoul(f[5], NULL, 10) : 0, n2 = f[6] ? strtoul(f[6], NULL, 10) : 0;
        char ctx[2048], msg[2048];
        const size_t cl = strcmp(f[3], "-") ? unhex(f[3], strlen(f[3]), ctx, sizeof(ctx)) : 0;
        const size_t ml = strcmp(f[4], "-") ? unhex(f[4], strlen(f[4]), msg, sizeof(msg)) : 0;
        const unsigned long kind = strtoul(f[0], NULL, 10), wallet = strtoul(f[1], NULL, 10),
                            generation = strtoul(f[2], NULL, 10);
        uint8_t signers[AUTH_SLOTS_MAX];
        size_t signer_count = 0;
        if (f[10] && strcmp(f[10], "-")) {
            for (char* t = strtok(f[10], ","); t && signer_count < AUTH_SLOTS_MAX; t = strtok(NULL, ",")) {
                signers[signer_count++] = (uint8_t)strtoul(t, NULL, 10);
            }
        }
        uint16_t old = 0;
        if (f[11] && strcmp(f[11], "-")) {
            for (char* t = strtok(f[11], ","); t; t = strtok(NULL, ",")) {
                const unsigned long x = strtoul(t, NULL, 10);
                old |= (x >= 1 && x <= AUTH_SLOTS_MAX) ? (uint16_t)(1u << (x - 1)) : 0;
            }
        }
        const int cok = auth_context_valid(ctx, cl), mok = auth_message_valid(msg, ml);
        auth_request_t r = { .kind = (auth_req_kind_t)kind,
            .wallet = (uint32_t)wallet,
            .generation = (uint32_t)generation,
            .context = strcmp(f[3], "-") ? ctx : NULL,
            .context_len = cl,
            .message = strcmp(f[4], "-") ? msg : NULL,
            .message_len = ml,
            .hash = (const uint8_t*)"\xde\xad\xbe\xef",
            .challenge = (const uint8_t*)msg,
            .series = (uint32_t)n1,
            .length = (uint32_t)n2,
            .sequence = (uint32_t)n1,
            .address = (kind == 7 && strcmp(f[4], "-")) ? msg : NULL,
            .address_len = kind == 7 ? ml : 0,
            .slots = f[7] ? (uint8_t)strtoul(f[7], NULL, 10) : 1,
            .threshold = f[8] ? (uint8_t)strtoul(f[8], NULL, 10) : 1,
            .slot = f[9] ? (uint8_t)strtoul(f[9], NULL, 10) : 1,
            .signer_count = (uint8_t)signer_count,
            .old = old };
        memcpy(r.signers, signers, sizeof(r.signers));
        const int needs_ctx = kind <= 2 || kind >= 5, needs_msg = kind == 1;
        const int counters_ok = kind < 5 || (generation <= AUTH_GENERATION_MAX && n1 <= AUTH_SEQUENCE_MAX
                                                && (kind != 5 || ml == AUTH_CHALLENGE_LEN)
                                                && (kind != 6 || (n2 >= 1 && n2 <= AUTH_CHAIN_LENGTH_MAX))
                                                && (kind != 7 || !r.address || auth_address_valid(msg, ml)));
        printf("{\"ctx_ok\":%s,\"msg_ok\":%s,\"pages\":", cok ? "true" : "false", mok ? "true" : "false");
        if (kind <= 8 && wallet <= AUTH_INDEX_MAX && generation <= AUTH_INDEX_MAX && counters_ok && (!needs_ctx || cok)
            && (!needs_msg || mok)) {
            check_pages(&r, 1);
        } else {
            printf("null");
        }
        printf("}\n");
    }
    return 0;
}
