// Lines of "<kind> <wallet> <generation> <context hex> <message hex>" in
// (hex "-" for none); one JSON object per line out:
//   {"ctx_ok":..,"msg_ok":..,"pages":[[title, body], ...] or null (invalid or refused)}
// kind: 0 share key, 1 sign, 2 replace, 3 watch-only, 4 everyday
#include "common.h"

int main(void)
{
    static char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        char* f[5];
        for (int i = 0; i < 5; ++i) {
            f[i] = strtok(i ? NULL : line, " \r\n");
            if (!f[i]) {
                abort();
            }
        }
        char ctx[2048], msg[2048];
        const size_t cl = strcmp(f[3], "-") ? unhex(f[3], strlen(f[3]), ctx, sizeof(ctx)) : 0;
        const size_t ml = strcmp(f[4], "-") ? unhex(f[4], strlen(f[4]), msg, sizeof(msg)) : 0;
        const unsigned long kind = strtoul(f[0], NULL, 10), wallet = strtoul(f[1], NULL, 10),
                            generation = strtoul(f[2], NULL, 10);
        const int cok = auth_context_valid(ctx, cl), mok = auth_message_valid(msg, ml);
        const auth_request_t r = { .kind = (auth_req_kind_t)kind,
            .wallet = (uint32_t)wallet,
            .generation = (uint32_t)generation,
            .context = strcmp(f[3], "-") ? ctx : NULL,
            .context_len = cl,
            .message = strcmp(f[4], "-") ? msg : NULL,
            .message_len = ml,
            .hash = (const uint8_t*)"\xde\xad\xbe\xef" };
        const int needs_ctx = kind <= 2, needs_msg = kind == 1;
        printf("{\"ctx_ok\":%s,\"msg_ok\":%s,\"pages\":", cok ? "true" : "false", mok ? "true" : "false");
        if (kind <= 4 && wallet <= AUTH_INDEX_MAX && generation <= AUTH_INDEX_MAX && (!needs_ctx || cok)
            && (!needs_msg || mok)) {
            check_pages(&r, 1);
        } else {
            printf("null");
        }
        printf("}\n");
    }
    return 0;
}
