// Shared checks for the C test drivers: the pages of a valid input must all
// render, fit the screen, keep spaces away from line edges, and read back as
// exactly the context and message.
#include "../../../main/authority_message.h"
#include "../../../main/authority_pages.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static inline int hexval(const char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

static inline size_t unhex(const char* s, size_t n, char* out, size_t cap)
{
    if (n % 2 || n / 2 > cap) {
        abort();
    }
    for (size_t i = 0; i < n / 2; ++i) {
        const int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]);
        if (a < 0 || b < 0) {
            abort();
        }
        out[i] = (char)(a * 16 + b);
    }
    return n / 2;
}

// Append the lines after the heading line of 'body' to 'out'; check edges.
static inline void take_lines(const char* body, char* out, size_t* out_len, size_t cap)
{
    const char* p = strchr(body, '\n');
    if (!p) {
        abort(); // every value page has a heading and at least one line
    }
    while (p) {
        const char* line = p + 1;
        const char* end = strchr(line, '\n');
        const size_t n = end ? (size_t)(end - line) : strlen(line);
        if (n == 0 || line[0] == ' ' || line[n - 1] == ' ' || *out_len + n > cap) {
            fprintf(stderr, "bad line in page: [%s]\n", body);
            abort();
        }
        memcpy(out + *out_len, line, n);
        *out_len += n;
        p = end;
    }
}

static inline void print_json_string(const char* s)
{
    putchar('"');
    for (const char* c = s; *c; ++c) {
        if (*c == '"' || *c == '\\') {
            printf("\\%c", *c);
        } else if (*c == '\n') {
            printf("\\n");
        } else {
            putchar(*c);
        }
    }
    putchar('"');
}

// Heading a value's pages start with, for reading the value back
static inline const char* value_heading(const auth_request_t* r)
{
    switch (r->kind) {
    case AUTH_REQ_SHARE_KEY:
        return "Share key for";
    case AUTH_REQ_SIGN:
        return "Sign for";
    case AUTH_REQ_REPLACE:
        return "Replace for";
    case AUTH_REQ_SIGNUP:
        return "Create an account at";
    case AUTH_REQ_CHAIN:
        return "Register a sign-in chain at";
    case AUTH_REQ_CONTACT:
        return r->address ? "Set contact address at" : "Remove contact address at";
    case AUTH_REQ_SWAP: {
        static char head[40];
        snprintf(head, sizeof(head), "Replace seed #%u at", (unsigned)r->slot);
        return head;
    }
    default:
        return NULL;
    }
}

// Returns the page count (0: refused); aborts on any broken invariant.  If
// 'print', writes the pages as a JSON array (or null).
static inline size_t check_pages(const auth_request_t* r, int print)
{
    const size_t n = auth_pages_count(r);
    if (n == 0) {
        if (print) {
            printf("null");
        }
        return 0; // refused: allowed (the Python mirror must agree; tests check that)
    }
    if (n < 2) {
        fprintf(stderr, "valid request but %zu pages\n", n);
        abort();
    }
    const char* heading = value_heading(r);
    char got_ctx[AUTH_CONTEXT_MAX_LEN + 1], got_msg[AUTH_MESSAGE_MAX_LEN + 1];
    size_t gcl = 0, gml = 0;
    if (print) {
        printf("[");
    }
    for (size_t i = 0; i < n; ++i) {
        char title[AUTH_PAGE_TITLE_MAX + 1], body[AUTH_PAGE_BODY_MAX + 1];
        if (!auth_page(r, i, title, sizeof(title), body, sizeof(body))) {
            abort();
        }
        const size_t bl = strlen(body);
        if (bl >= AUTH_PAGE_BODY_MAX || !auth_text_fits(body, bl)) {
            fprintf(stderr, "page does not fit: [%s]\n", body);
            abort();
        }
        const size_t hl = heading ? strlen(heading) : 0;
        if (heading && !strncmp(body, heading, hl) && (body[hl] == ':' || !strncmp(body + hl, " (cont.):", 9))) {
            take_lines(body, got_ctx, &gcl, AUTH_CONTEXT_MAX_LEN);
        } else if (!strcmp(title, "Message")) {
            take_lines(body, got_msg, &gml, AUTH_MESSAGE_MAX_LEN);
        }
        if (print) {
            printf("%s[", i ? "," : "");
            print_json_string(title);
            printf(",");
            print_json_string(body);
            printf("]");
        }
    }
    if (print) {
        printf("]");
    }
    if (heading && (gcl != r->context_len || memcmp(got_ctx, r->context, gcl))) {
        fprintf(stderr, "context does not read back\n");
        abort();
    }
    if (r->kind == AUTH_REQ_SIGN && (gml != r->message_len || memcmp(got_msg, r->message, gml))) {
        fprintf(stderr, "message does not read back\n");
        abort();
    }
    if (r->kind != AUTH_REQ_SIGN && gml) {
        abort();
    }
    char t[AUTH_PAGE_TITLE_MAX + 1], b[AUTH_PAGE_BODY_MAX + 1];
    if (auth_page(r, n, t, sizeof(t), b, sizeof(b))) {
        abort(); // past the end must fail
    }
    return n;
}
