#ifndef AUTHORITY_MESSAGE_H_
#define AUTHORITY_MESSAGE_H_

// What the device signs: a text message, for a context, with one of that
// context's keys.  No device dependencies: built and checked on the host too.
//
// context  1-64 chars of [a-z0-9._:/@-], names who the key is for
// index    0 .. 2^31-1, selects the key within the context (rotation)
// message  1-512 chars of printable ASCII (no line breaks), no space at the
//          start or end and no two spaces together, so every space is
//          visible on screen (the device breaks lines only between two
//          non-space characters)

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_CONTEXT_MAX_LEN 64
#define AUTH_KEY_INDEX_MAX 0x7fffffffu
#define AUTH_MESSAGE_MAX_LEN 512

bool auth_is_context_char(char c);
bool auth_context_valid(const char* context, size_t len);
bool auth_message_valid(const char* message, size_t len);

#endif /* AUTHORITY_MESSAGE_H_ */
