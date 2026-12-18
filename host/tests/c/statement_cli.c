// The statements the device composes (main/authority_message.c), and the check that
// authority_sign refuses a free-text message that begins like one.  One request per line:
//   signup <key set hex> <everyday hex> <generation> <challenge hex>
//   swap <slot> <curve hex> <hash hex> <sequence>
//   chain <generation> <series> <anchor hex> <length>
//   contact <address hex or -> <sequence>          ("-": remove the contact address)
//   start <message hex>
// One JSON line out: {"text": "..."} (null if the device refuses the inputs) or {"start": true|false}.
#include "common.h"

int main(void)
{
    static char line[4096];
    while (fgets(line, sizeof(line), stdin)) {
        char* f[6] = { 0 };
        for (int i = 0; i < 6; ++i) {
            f[i] = strtok(i ? NULL : line, " \r\n");
        }
        if (!f[0]) {
            abort();
        }
        char out[AUTH_MESSAGE_MAX_LEN + 1];
        char a[512], b[512], c[512];
        size_t n = 0;
        if (!strcmp(f[0], "start")) {
            const size_t ml = strcmp(f[1], "-") ? unhex(f[1], strlen(f[1]), a, sizeof(a)) : 0;
            printf("{\"start\":%s}\n", auth_message_is_statement(a, ml) ? "true" : "false");
            continue;
        }
        if (!strcmp(f[0], "signup")) {
            unhex(f[1], strlen(f[1]), a, sizeof(a));
            unhex(f[2], strlen(f[2]), b, sizeof(b));
            const size_t cl = unhex(f[4], strlen(f[4]), c, sizeof(c));
            n = cl == AUTH_CHALLENGE_LEN ? auth_signup_statement(out, sizeof(out), (const uint8_t*)a,
                    (const uint8_t*)b, (uint32_t)strtoul(f[3], NULL, 10), (const uint8_t*)c)
                                         : 0;
        } else if (!strcmp(f[0], "swap")) {
            unhex(f[2], strlen(f[2]), a, sizeof(a));
            unhex(f[3], strlen(f[3]), b, sizeof(b));
            n = auth_swap_statement(out, sizeof(out), (uint32_t)strtoul(f[1], NULL, 10), (const uint8_t*)a,
                (const uint8_t*)b, (uint32_t)strtoul(f[4], NULL, 10));
        } else if (!strcmp(f[0], "chain")) {
            unhex(f[3], strlen(f[3]), a, sizeof(a));
            n = auth_chain_statement(out, sizeof(out), (uint32_t)strtoul(f[1], NULL, 10),
                (uint32_t)strtoul(f[2], NULL, 10), (const uint8_t*)a, (uint32_t)strtoul(f[4], NULL, 10));
        } else if (!strcmp(f[0], "contact")) {
            const int remove = !strcmp(f[1], "-");
            const size_t al = remove ? 0 : unhex(f[1], strlen(f[1]), a, sizeof(a));
            n = auth_contact_statement(out, sizeof(out), remove ? NULL : a, al, (uint32_t)strtoul(f[2], NULL, 10));
        } else {
            abort();
        }
        if (n) {
            if (strlen(out) != n || !auth_message_valid(out, n)) {
                abort();
            }
            printf("{\"text\":");
            print_json_string(out);
            printf("}\n");
        } else {
            printf("{\"text\":null}\n");
        }
    }
    return 0;
}
