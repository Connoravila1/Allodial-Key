#ifndef AUTHORITY_STATEMENT_H_
#define AUTHORITY_STATEMENT_H_

// Statements: the only things the authority keys ever sign.
//
// A statement is a small CBOR map in one canonical encoding (see
// docs/AUTHORITY.md).  The device parses the exact bytes it will sign,
// rejects anything that is not the single canonical encoding, shows every
// field to the user, and signs a tagged hash of those same bytes.
//
// This file has no device dependencies so it can be built and tested on a
// host machine.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_MAX_STATEMENT_LEN 1024

#define AUTH_TYPE_INTENT 1
#define AUTH_TYPE_GRANT 2

#define AUTH_CONTEXT_MAX_LEN 64
#define AUTH_ACTION_MAX_LEN 32
#define AUTH_LABEL_MAX_LEN 20
#define AUTH_VALUE_MAX_LEN 64
#define AUTH_NAME_MAX_LEN 32
#define AUTH_MAX_FIELDS 10
#define AUTH_MAX_ACTIONS 8
#define AUTH_MAX_CAVEATS 8
#define AUTH_MAX_ONEOF 8
#define AUTH_MAX_DEPTH 3
#define AUTH_NONCE_MIN_LEN 8
#define AUTH_NONCE_MAX_LEN 64
#define AUTH_KEY_INDEX_MAX 0x7fffffffu
#define AUTH_TIME_MAX 0xffffffffffull // year ~36812: rejects absurd values

#define AUTH_CAVEAT_MAX 1 // field holds a decimal integer <= value
#define AUTH_CAVEAT_EQ 2 // field equals value
#define AUTH_CAVEAT_ONEOF 3 // field equals one of the values

// Map keys
#define AUTH_K_TYPE 0
#define AUTH_K_CONTEXT 1
#define AUTH_K_INDEX 2
// intent
#define AUTH_K_ACTION 3
#define AUTH_K_FIELDS 4
#define AUTH_K_EXPIRES 5
#define AUTH_K_NONCE 6
// grant
#define AUTH_K_DELEGATE 3
#define AUTH_K_NAME 4
#define AUTH_K_ACTIONS 5
#define AUTH_K_CAVEATS 6
#define AUTH_K_GRANT_EXPIRES 7
#define AUTH_K_DEPTH 8
#define AUTH_K_PARENT 9

typedef struct {
    const char* p;
    size_t len;
} auth_text_t;

typedef struct {
    const uint8_t* p;
    size_t len;
} auth_bytes_t;

typedef struct {
    uint32_t op;
    auth_text_t field;
    uint64_t max; // AUTH_CAVEAT_MAX
    auth_text_t eq; // AUTH_CAVEAT_EQ
    size_t num_oneof; // AUTH_CAVEAT_ONEOF
    auth_text_t oneof[AUTH_MAX_ONEOF];
} auth_caveat_t;

typedef struct {
    uint32_t type;
    auth_text_t context;
    uint32_t key_index;

    // intent
    auth_text_t action;
    size_t num_fields;
    auth_text_t field_label[AUTH_MAX_FIELDS];
    auth_text_t field_value[AUTH_MAX_FIELDS];
    bool has_expires;
    uint64_t expires; // intent (optional) and grant (required)
    auth_bytes_t nonce;

    // grant
    auth_bytes_t delegate; // 32-byte x-only public key
    auth_text_t name;
    size_t num_actions;
    auth_text_t actions[AUTH_MAX_ACTIONS];
    size_t num_caveats;
    auth_caveat_t caveats[AUTH_MAX_CAVEATS];
    uint32_t depth;
    bool has_parent;
    auth_bytes_t parent;
} auth_statement_t;

// Parse and validate a statement.  On success all pointers in *out point into
// 'bytes', which must outlive *out.  'allow_parent' is false on the device:
// the device signs only grants made directly by its own keys.
// Returns NULL on success, or a short static error string.
const char* auth_statement_parse(const uint8_t* bytes, size_t len, bool allow_parent, auth_statement_t* out);

// Character classes (exposed for tests)
bool auth_is_context_char(char c);
bool auth_is_action_char(char c);
bool auth_is_display_char(char c);
bool auth_is_label_char(char c); // display chars except ':'

#endif /* AUTHORITY_STATEMENT_H_ */
