// Test driver: one command per line on stdin, one result line on stdout.
//   key <secret32>                    -> public key
//   sign <secret32> <msg> <r16>       -> signature
//   verify <pk32> <msg> <sig>         -> 1 or 0
//   rdev <secret32> <msg> <commit32>  -> device part of R
//   rand <rdev16> <entropy32>         -> R
// Hex arguments; "-" is an empty message.
#include "../../../main/authority_hashsig.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static size_t unhex(const char* s, uint8_t* out, size_t max)
{
    if (!strcmp(s, "-")) {
        return 0;
    }
    const size_t n = strlen(s) / 2;
    if (n > max) {
        exit(2);
    }
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        if (sscanf(s + 2 * i, "%2x", &v) != 1) {
            exit(2);
        }
        out[i] = (uint8_t)v;
    }
    return n;
}

static void hex(const uint8_t* d, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        printf("%02x", d[i]);
    }
    printf("\n");
}

static char line[40000], a[20000], b[20000], c[20000], cmd[16];
static uint8_t x[10000], y[10000], z[10000];

int main(void)
{
    while (fgets(line, sizeof(line), stdin)) {
        a[0] = b[0] = c[0] = 0;
        if (sscanf(line, "%15s %19999s %19999s %19999s", cmd, a, b, c) < 2) {
            continue;
        }
        auth_hs_key_t k;
        if (!strcmp(cmd, "key")) {
            unhex(a, x, 32);
            auth_hs_key(x, &k);
            uint8_t pk[AUTH_HS_PK_LEN];
            auth_hs_public(&k, pk);
            hex(pk, sizeof(pk));
        } else if (!strcmp(cmd, "sign")) {
            unhex(a, x, 32);
            const size_t ml = unhex(b, y, sizeof(y));
            unhex(c, z, 16);
            auth_hs_key(x, &k);
            uint8_t* sig = malloc(AUTH_HS_SIG_LEN);
            auth_hs_sign(&k, y, ml, z, sig);
            hex(sig, AUTH_HS_SIG_LEN);
            free(sig);
        } else if (!strcmp(cmd, "verify")) {
            unhex(a, x, 32);
            const size_t ml = unhex(b, y, sizeof(y));
            const size_t sl = unhex(c, z, sizeof(z));
            uint8_t* m = malloc(ml ? ml : 1); // exact-size copies so ASan sees any overread
            uint8_t* s = malloc(sl ? sl : 1);
            memcpy(m, y, ml);
            memcpy(s, z, sl);
            printf("%d\n", auth_hs_verify(x, m, ml, s, sl) ? 1 : 0);
            free(m);
            free(s);
        } else if (!strcmp(cmd, "rdev")) {
            unhex(a, x, 32);
            const size_t ml = unhex(b, y, sizeof(y));
            unhex(c, z, 32);
            auth_hs_key(x, &k);
            uint8_t r[AUTH_HS_N];
            auth_hs_device_part(&k, y, ml, z, r);
            hex(r, sizeof(r));
        } else if (!strcmp(cmd, "rand")) {
            unhex(a, x, 16);
            unhex(b, y, 32);
            uint8_t r[AUTH_HS_N];
            auth_hs_randomizer(x, y, r);
            hex(r, sizeof(r));
        } else {
            return 2;
        }
        fflush(stdout);
    }
    return 0;
}
