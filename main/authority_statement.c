#ifndef AMALGAMATED_BUILD
#include "authority_statement.h"

#include <string.h>

// A strict reader for the one CBOR subset statements use:
//   major 0 unsigned int, 2 byte string, 3 text string, 4 array, 5 map;
//   every length/value in its shortest form; definite lengths only;
//   map keys are unsigned ints in strictly increasing order.
// Anything else (negative ints, tags, floats, simple values, indefinite
// lengths, non-shortest heads, trailing bytes) is rejected, so each
// statement has exactly one byte encoding.

#define MT_UINT 0
#define MT_BYTES 2
#define MT_TEXT 3
#define MT_ARRAY 4
#define MT_MAP 5

typedef struct {
    const uint8_t* p;
    const uint8_t* end;
} rd_t;

// Read an item head.  Returns false on any malformed/non-canonical head.
static bool rd_head(rd_t* r, uint8_t* major, uint64_t* arg)
{
    if (r->p >= r->end) {
        return false;
    }
    const uint8_t ib = *r->p++;
    *major = ib >> 5;
    const uint8_t ai = ib & 0x1f;
    if (*major != MT_UINT && *major != MT_BYTES && *major != MT_TEXT && *major != MT_ARRAY && *major != MT_MAP) {
        return false;
    }
    if (ai < 24) {
        *arg = ai;
        return true;
    }
    size_t n;
    uint64_t min;
    switch (ai) {
    case 24:
        n = 1;
        min = 24;
        break;
    case 25:
        n = 2;
        min = 0x100;
        break;
    case 26:
        n = 4;
        min = 0x10000;
        break;
    case 27:
        n = 8;
        min = 0x100000000ull;
        break;
    default:
        return false; // 28-30 reserved, 31 indefinite
    }
    if ((size_t)(r->end - r->p) < n) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        v = (v << 8) | *r->p++;
    }
    if (v < min) {
        return false; // not shortest form
    }
    *arg = v;
    return true;
}

static bool rd_uint(rd_t* r, uint64_t* v)
{
    uint8_t mt;
    return rd_head(r, &mt, v) && mt == MT_UINT;
}

static bool rd_str(rd_t* r, uint8_t want_mt, const uint8_t** p, size_t* len)
{
    uint8_t mt;
    uint64_t n;
    if (!rd_head(r, &mt, &n) || mt != want_mt || n > (uint64_t)(r->end - r->p)) {
        return false;
    }
    *p = r->p;
    *len = (size_t)n;
    r->p += n;
    return true;
}

static bool rd_array(rd_t* r, uint64_t* n)
{
    uint8_t mt;
    return rd_head(r, &mt, n) && mt == MT_ARRAY;
}

bool auth_is_context_char(const char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_' || c == ':'
        || c == '/' || c == '@';
}

bool auth_is_action_char(const char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
}

bool auth_is_display_char(const char c) { return c >= 0x20 && c <= 0x7e; }

// Labels are shown as "label:\nvalue", so they may not contain ':'
bool auth_is_label_char(const char c) { return auth_is_display_char(c) && c != ':'; }

static bool chars_ok(const char* p, const size_t len, bool (*ok)(char))
{
    for (size_t i = 0; i < len; ++i) {
        if (!ok(p[i])) {
            return false;
        }
    }
    return true;
}

// Text with a character class and length bounds
static bool rd_text(rd_t* r, auth_text_t* t, const size_t minlen, const size_t maxlen, bool (*ok)(char))
{
    const uint8_t* p;
    size_t len;
    if (!rd_str(r, MT_TEXT, &p, &len) || len < minlen || len > maxlen) {
        return false;
    }
    if (!chars_ok((const char*)p, len, ok)) {
        return false;
    }
    // Display text may not start or end with a space, and has no double spaces,
    // so what the screen shows cannot hide differences in whitespace.
    if ((ok == auth_is_display_char || ok == auth_is_label_char) && len) {
        if (p[0] == ' ' || p[len - 1] == ' ') {
            return false;
        }
        for (size_t i = 1; i < len; ++i) {
            if (p[i] == ' ' && p[i - 1] == ' ') {
                return false;
            }
        }
    }
    t->p = (const char*)p;
    t->len = len;
    return true;
}

static bool text_eq(const auth_text_t* a, const auth_text_t* b)
{
    return a->len == b->len && !memcmp(a->p, b->p, a->len);
}

static const char* parse_fields(rd_t* r, auth_statement_t* s)
{
    uint64_t n;
    if (!rd_array(r, &n) || n == 0 || n > AUTH_MAX_FIELDS) {
        return "Bad fields";
    }
    for (size_t i = 0; i < n; ++i) {
        uint64_t pair;
        if (!rd_array(r, &pair) || pair != 2) {
            return "Bad field";
        }
        if (!rd_text(r, &s->field_label[i], 1, AUTH_LABEL_MAX_LEN, auth_is_label_char)
            || !rd_text(r, &s->field_value[i], 1, AUTH_VALUE_MAX_LEN, auth_is_display_char)) {
            return "Bad field text";
        }
        for (size_t j = 0; j < i; ++j) {
            if (text_eq(&s->field_label[i], &s->field_label[j])) {
                return "Duplicate field";
            }
        }
    }
    s->num_fields = (size_t)n;
    return NULL;
}

static const char* parse_actions(rd_t* r, auth_statement_t* s)
{
    uint64_t n;
    if (!rd_array(r, &n) || n == 0 || n > AUTH_MAX_ACTIONS) {
        return "Bad actions";
    }
    for (size_t i = 0; i < n; ++i) {
        if (!rd_text(r, &s->actions[i], 1, AUTH_ACTION_MAX_LEN, auth_is_action_char)) {
            return "Bad action";
        }
        for (size_t j = 0; j < i; ++j) {
            if (text_eq(&s->actions[i], &s->actions[j])) {
                return "Duplicate action";
            }
        }
    }
    s->num_actions = (size_t)n;
    return NULL;
}

static const char* parse_caveats(rd_t* r, auth_statement_t* s)
{
    uint64_t n;
    if (!rd_array(r, &n) || n == 0 || n > AUTH_MAX_CAVEATS) {
        return "Bad caveats";
    }
    for (size_t i = 0; i < n; ++i) {
        auth_caveat_t* c = &s->caveats[i];
        uint64_t len, op;
        if (!rd_array(r, &len) || len != 3 || !rd_uint(r, &op)) {
            return "Bad caveat";
        }
        if (!rd_text(r, &c->field, 1, AUTH_LABEL_MAX_LEN, auth_is_label_char)) {
            return "Bad caveat field";
        }
        c->op = (uint32_t)op;
        if (op == AUTH_CAVEAT_MAX) {
            if (!rd_uint(r, &c->max)) {
                return "Bad caveat max";
            }
        } else if (op == AUTH_CAVEAT_EQ) {
            if (!rd_text(r, &c->eq, 1, AUTH_VALUE_MAX_LEN, auth_is_display_char)) {
                return "Bad caveat value";
            }
        } else if (op == AUTH_CAVEAT_ONEOF) {
            uint64_t m;
            if (!rd_array(r, &m) || m < 2 || m > AUTH_MAX_ONEOF) {
                return "Bad caveat list";
            }
            for (size_t j = 0; j < m; ++j) {
                if (!rd_text(r, &c->oneof[j], 1, AUTH_VALUE_MAX_LEN, auth_is_display_char)) {
                    return "Bad caveat value";
                }
                for (size_t k = 0; k < j; ++k) {
                    if (text_eq(&c->oneof[j], &c->oneof[k])) {
                        return "Duplicate caveat value";
                    }
                }
            }
            c->num_oneof = (size_t)m;
        } else {
            return "Unknown caveat";
        }
    }
    s->num_caveats = (size_t)n;
    return NULL;
}

const char* auth_statement_parse(const uint8_t* bytes, const size_t len, const bool allow_parent, auth_statement_t* s)
{
    if (!bytes || !s || len == 0 || len > AUTH_MAX_STATEMENT_LEN) {
        return "Bad length";
    }
    memset(s, 0, sizeof(*s));
    rd_t r = { .p = bytes, .end = bytes + len };

    uint8_t mt;
    uint64_t nkeys;
    if (!rd_head(&r, &mt, &nkeys) || mt != MT_MAP || nkeys < 3 || nkeys > 16) {
        return "Not a statement";
    }

    // Common keys 0,1,2 are required and come first
    uint64_t key, v;
    if (!rd_uint(&r, &key) || key != AUTH_K_TYPE || !rd_uint(&r, &v)) {
        return "Bad type";
    }
    if (v != AUTH_TYPE_INTENT && v != AUTH_TYPE_GRANT) {
        return "Unknown type";
    }
    s->type = (uint32_t)v;
    if (!rd_uint(&r, &key) || key != AUTH_K_CONTEXT
        || !rd_text(&r, &s->context, 1, AUTH_CONTEXT_MAX_LEN, auth_is_context_char)) {
        return "Bad context";
    }
    if (!rd_uint(&r, &key) || key != AUTH_K_INDEX || !rd_uint(&r, &v) || v > AUTH_KEY_INDEX_MAX) {
        return "Bad key index";
    }
    s->key_index = (uint32_t)v;

    uint64_t prev = AUTH_K_INDEX;
    uint32_t seen = 0;
    for (uint64_t i = 3; i < nkeys; ++i) {
        if (!rd_uint(&r, &key) || key <= prev || key > 31) {
            return "Bad key order";
        }
        prev = key;
        seen |= 1u << key;
        const char* err = NULL;

        if (s->type == AUTH_TYPE_INTENT) {
            switch (key) {
            case AUTH_K_ACTION:
                if (!rd_text(&r, &s->action, 1, AUTH_ACTION_MAX_LEN, auth_is_action_char)) {
                    err = "Bad action";
                }
                break;
            case AUTH_K_FIELDS:
                err = parse_fields(&r, s);
                break;
            case AUTH_K_EXPIRES:
                if (!rd_uint(&r, &s->expires) || s->expires == 0 || s->expires > AUTH_TIME_MAX) {
                    err = "Bad expiry";
                }
                s->has_expires = true;
                break;
            case AUTH_K_NONCE: {
                const uint8_t* p = NULL;
                size_t n = 0;
                if (!rd_str(&r, MT_BYTES, &p, &n) || n < AUTH_NONCE_MIN_LEN || n > AUTH_NONCE_MAX_LEN) {
                    err = "Bad nonce";
                }
                s->nonce.p = p;
                s->nonce.len = n;
                break;
            }
            default:
                err = "Unknown key";
            }
        } else {
            switch (key) {
            case AUTH_K_DELEGATE: {
                const uint8_t* p = NULL;
                size_t n = 0;
                if (!rd_str(&r, MT_BYTES, &p, &n) || n != 32) {
                    err = "Bad delegate";
                }
                s->delegate.p = p;
                s->delegate.len = n;
                break;
            }
            case AUTH_K_NAME:
                if (!rd_text(&r, &s->name, 1, AUTH_NAME_MAX_LEN, auth_is_display_char)) {
                    err = "Bad name";
                }
                break;
            case AUTH_K_ACTIONS:
                err = parse_actions(&r, s);
                break;
            case AUTH_K_CAVEATS:
                err = parse_caveats(&r, s);
                break;
            case AUTH_K_GRANT_EXPIRES:
                if (!rd_uint(&r, &s->expires) || s->expires == 0 || s->expires > AUTH_TIME_MAX) {
                    err = "Bad expiry";
                }
                s->has_expires = true;
                break;
            case AUTH_K_DEPTH:
                if (!rd_uint(&r, &v) || v == 0 || v > AUTH_MAX_DEPTH) {
                    err = "Bad depth";
                }
                s->depth = (uint32_t)v;
                break;
            case AUTH_K_PARENT: {
                const uint8_t* p = NULL;
                size_t n = 0;
                if (!allow_parent) {
                    err = "Parent not allowed";
                } else if (!rd_str(&r, MT_BYTES, &p, &n) || n != 32) {
                    err = "Bad parent";
                } else {
                    s->parent.p = p;
                    s->parent.len = n;
                    s->has_parent = true;
                }
                break;
            }
            default:
                err = "Unknown key";
            }
        }
        if (err) {
            return err;
        }
    }

    if (r.p != r.end) {
        return "Trailing bytes";
    }

    // Required keys
    if (s->type == AUTH_TYPE_INTENT) {
        if (!(seen & (1u << AUTH_K_ACTION))) {
            return "Missing action";
        }
    } else {
        const uint32_t req = (1u << AUTH_K_DELEGATE) | (1u << AUTH_K_NAME) | (1u << AUTH_K_ACTIONS)
            | (1u << AUTH_K_GRANT_EXPIRES);
        if ((seen & req) != req) {
            return "Missing grant field";
        }
    }
    return NULL;
}
#endif // AMALGAMATED_BUILD
