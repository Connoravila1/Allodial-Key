// Test driver for the device's statement parser and page text.
// Reads one hex-encoded statement per line on stdin and prints one JSON line
// per input: {"ok":false,"err":"..."} or {"ok":true, ...parsed fields..., "pages":[[title, body], ...]}.
// Built with -fsanitize=address,undefined by tests/run_c_tests.sh.

#include "../../../main/authority_pages.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void put_json_str(const char* p, size_t len)
{
    putchar('"');
    for (size_t i = 0; i < len; ++i) {
        const unsigned char c = (unsigned char)p[i];
        if (c == '"' || c == '\\') {
            putchar('\\');
            putchar(c);
        } else if (c == '\n') {
            fputs("\\n", stdout);
        } else if (c < 0x20 || c > 0x7e) {
            printf("\\u%04x", c);
        } else {
            putchar(c);
        }
    }
    putchar('"');
}

static void put_text(const auth_text_t* t) { put_json_str(t->p, t->len); }

static void put_hex(const uint8_t* p, size_t len)
{
    putchar('"');
    for (size_t i = 0; i < len; ++i) {
        printf("%02x", p[i]);
    }
    putchar('"');
}

static int hexval(int c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if (c >= 'a' && c <= 'f')
        return c - 'a' + 10;
    if (c >= 'A' && c <= 'F')
        return c - 'A' + 10;
    return -1;
}

static void handle(const uint8_t* buf, size_t len)
{
    auth_statement_t s;
    const char* err = auth_statement_parse(buf, len, true, &s);
    if (err) {
        printf("{\"ok\":false,\"err\":");
        put_json_str(err, strlen(err));
        printf("}\n");
        return;
    }
    // Every pointer must lie inside the input
#define IN(t)                                                                                                          \
    do {                                                                                                               \
        if ((t).len && ((const uint8_t*)(t).p < buf || (const uint8_t*)(t).p + (t).len > buf + len))                   \
            abort();                                                                                                   \
    } while (0)
    IN(s.context);
    printf("{\"ok\":true,\"type\":%u,\"context\":", (unsigned)s.type);
    put_text(&s.context);
    printf(",\"index\":%u", (unsigned)s.key_index);
    if (s.type == AUTH_TYPE_INTENT) {
        IN(s.action);
        printf(",\"action\":");
        put_text(&s.action);
        printf(",\"fields\":[");
        for (size_t i = 0; i < s.num_fields; ++i) {
            IN(s.field_label[i]);
            IN(s.field_value[i]);
            printf("%s[", i ? "," : "");
            put_text(&s.field_label[i]);
            putchar(',');
            put_text(&s.field_value[i]);
            putchar(']');
        }
        printf("]");
        if (s.has_expires)
            printf(",\"expires\":%llu", (unsigned long long)s.expires);
        else
            printf(",\"expires\":null");
        if (s.nonce.len) {
            IN(s.nonce);
            printf(",\"nonce\":");
            put_hex(s.nonce.p, s.nonce.len);
        } else {
            printf(",\"nonce\":null");
        }
    } else {
        IN(s.delegate);
        IN(s.name);
        printf(",\"delegate\":");
        put_hex(s.delegate.p, s.delegate.len);
        printf(",\"name\":");
        put_text(&s.name);
        printf(",\"actions\":[");
        for (size_t i = 0; i < s.num_actions; ++i) {
            IN(s.actions[i]);
            printf("%s", i ? "," : "");
            put_text(&s.actions[i]);
        }
        printf("],\"caveats\":[");
        for (size_t i = 0; i < s.num_caveats; ++i) {
            const auth_caveat_t* c = &s.caveats[i];
            IN(c->field);
            printf("%s[%u,", i ? "," : "", (unsigned)c->op);
            put_text(&c->field);
            putchar(',');
            if (c->op == AUTH_CAVEAT_MAX) {
                printf("%llu", (unsigned long long)c->max);
            } else if (c->op == AUTH_CAVEAT_EQ) {
                IN(c->eq);
                put_text(&c->eq);
            } else {
                putchar('[');
                for (size_t j = 0; j < c->num_oneof; ++j) {
                    IN(c->oneof[j]);
                    printf("%s", j ? "," : "");
                    put_text(&c->oneof[j]);
                }
                putchar(']');
            }
            putchar(']');
        }
        printf("],\"expires\":%llu,\"depth\":%u", (unsigned long long)s.expires, (unsigned)s.depth);
        if (s.has_parent) {
            IN(s.parent);
            printf(",\"parent\":");
            put_hex(s.parent.p, s.parent.len);
        } else {
            printf(",\"parent\":null");
        }
    }

    // Pages: must all render without truncation
    const uint8_t hash[32] = { 0xde, 0xad, 0xbe, 0xef };
    const size_t n = auth_pages_count(&s);
    if (!auth_pages_displayable(&s)) {
        abort(); // every statement the parser accepts must display in full
    }
    printf(",\"pages\":[");
    for (size_t i = 0; i < n; ++i) {
        char title[AUTH_PAGE_TITLE_MAX + 1];
        char body[AUTH_PAGE_BODY_MAX + 1];
        if (!auth_page(&s, hash, i, title, sizeof(title), body, sizeof(body))) {
            abort(); // a statement the parser accepts must always display
        }
        printf("%s[", i ? "," : "");
        put_json_str(title, strlen(title));
        putchar(',');
        put_json_str(body, strlen(body));
        putchar(']');
    }
    char t[AUTH_PAGE_TITLE_MAX + 1], b[AUTH_PAGE_BODY_MAX + 1];
    if (auth_page(&s, hash, n, t, sizeof(t), b, sizeof(b))) {
        abort(); // past the end must fail
    }
    printf("]}\n");
}

int main(void)
{
    static char line[8192];
    static uint8_t buf[4096];
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = strcspn(line, "\r\n");
        line[n] = '\0';
        if (n % 2 || n / 2 > sizeof(buf)) {
            printf("{\"ok\":false,\"err\":\"driver: bad hex\"}\n");
            continue;
        }
        size_t len = n / 2;
        int bad = 0;
        for (size_t i = 0; i < len; ++i) {
            const int hi = hexval(line[2 * i]), lo = hexval(line[2 * i + 1]);
            if (hi < 0 || lo < 0)
                bad = 1;
            buf[i] = (uint8_t)(hi << 4 | lo);
        }
        if (bad) {
            printf("{\"ok\":false,\"err\":\"driver: bad hex\"}\n");
            continue;
        }
        // Exact-size heap copy so ASan catches any read past the end
        uint8_t* exact = malloc(len ? len : 1);
        memcpy(exact, buf, len);
        handle(exact, len);
        free(exact);
        fflush(stdout);
    }
    return 0;
}
