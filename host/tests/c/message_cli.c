// Lines of "<context hex> <index> <message hex>" in; one JSON object per line
// out: {"ctx_ok":..,"msg_ok":..,"pages":[[title, body], ...] or null (invalid or refused)}
#include "common.h"

int main(void)
{
    static char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        char *a = strtok(line, " \r\n"), *b = strtok(NULL, " \r\n"), *c = strtok(NULL, " \r\n");
        if (!a || !b || !c) {
            abort();
        }
        char ctx[2048], msg[2048];
        const size_t cl = unhex(a, strlen(a), ctx, sizeof(ctx));
        const size_t ml = unhex(c, strlen(c), msg, sizeof(msg));
        const unsigned long index = strtoul(b, NULL, 10);
        const int cok = auth_context_valid(ctx, cl), mok = auth_message_valid(msg, ml);
        printf("{\"ctx_ok\":%s,\"msg_ok\":%s,\"pages\":", cok ? "true" : "false", mok ? "true" : "false");
        if (cok && mok && index <= AUTH_KEY_INDEX_MAX) {
            check_pages(ctx, cl, (uint32_t)index, msg, ml, 1);
        } else {
            printf("null");
        }
        printf("}\n");
    }
    return 0;
}
