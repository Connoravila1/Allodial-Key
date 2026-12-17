#ifndef UTIL_H_
#define UTIL_H_

#include <ctype.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "../jade_assert.h"

// NOTE: the ESP32-S3 SIMD copies (esp-dsp's dsps_memcpy_aes3 and dsps_memset_aes3) are not used: the esp-dsp
// dependency went when the wallet functions did, and nothing else here needs it
#include <string.h>
#define jmemcpy memcpy
#define jmemset memset

static inline int safe_isalnum(int c) { return isalnum((unsigned char)c); }
static inline int safe_isdigit(int c) { return isdigit((unsigned char)c); }
static inline int safe_isgraph(int c) { return isgraph((unsigned char)c); }
static inline int safe_isprint(int c) { return isprint((unsigned char)c); }
static inline int safe_isspace(int c) { return isspace((unsigned char)c); }
static inline int safe_isupper(int c) { return isupper((unsigned char)c); }
static inline int safe_isxdigit(int c) { return isxdigit((unsigned char)c); }
static inline int safe_tolower(int c) { return tolower((unsigned char)c); }
static inline int safe_toupper(int c) { return toupper((unsigned char)c); }

static inline uint16_t min_u16(uint16_t a, uint16_t b) { return a < b ? a : b; }

static inline const char* make_empty_none(const char* pstr) { return (!pstr || *pstr == '\0') ? "<None>" : pstr; }

static inline void reverse(uint8_t* dest, const uint8_t* src, const size_t len)
{
    JADE_ASSERT(dest);
    JADE_ASSERT(src);

    for (size_t i = 0; i < len; ++i) {
        dest[i] = src[len - 1 - i];
    }
}

// flip the order of the bytes in-place
static inline void reverse_in_place(uint8_t* buf, size_t len)
{
    JADE_ASSERT(buf);

    for (uint8_t *c1 = buf, *c2 = buf + len - 1; c1 < c2; ++c1, --c2) {
        const uint8_t tmp = *c1;
        *c1 = *c2;
        *c2 = tmp;
    }
}

static inline void uint32_to_be(const uint32_t val, uint8_t* buffer)
{
    JADE_ASSERT(buffer);

    buffer[0] = (val >> 24) & 0xFF;
    buffer[1] = (val >> 16) & 0xFF;
    buffer[2] = (val >> 8) & 0xFF;
    buffer[3] = val & 0xFF;
}

static inline bool string_all(const char* s, int (*fntest)(int))
{
    JADE_ASSERT(s);
    JADE_ASSERT(fntest);

    while (*s) {
        if (!fntest(*s++)) {
            return false;
        }
    }
    return true;
}

static inline bool string_n_all(const char* s, size_t len, int (*fntest)(int))
{
    JADE_ASSERT(s);
    JADE_ASSERT(fntest);

    while (len--) {
        if (!fntest(*s++)) {
            return false;
        }
    }
    return true;
}

static inline void map_string(char* s, int (*fnmap)(int))
{
    JADE_ASSERT(s);
    JADE_ASSERT(fnmap);

    while (*s) {
        *s = fnmap(*s);
        ++s;
    }
}

// Bip32 path utils
#define BIP32_MAX_CHILD_INDEX 0x7fffffff

static inline bool ishardened(const uint32_t n) { return n & 0x80000000; }
static inline uint32_t harden(const uint32_t n) { return n | 0x80000000; }
static inline uint32_t unharden(const uint32_t n) { return n & ~0x80000000; }

// Return the first index where all remaining elements are unhardened.
// A return value >= `path_len` indicates the entire path is hardened.
static inline size_t path_get_unhardened_tail_index(const uint32_t* path, const size_t path_len)
{
    size_t path_tail_start = 0;
    for (size_t i = 0; i < path_len; ++i) {
        if (ishardened(path[i])) {
            path_tail_start = i + 1;
        }
    }
    return path_tail_start;
}

// Add two uint64 values, returning false on overflow (leaving '*result' untouched)
WARN_UNUSED_RESULT static inline bool checked_add_uint64(const uint64_t lhs, const uint64_t rhs, uint64_t* result)
{
    JADE_ASSERT(result);

    if (lhs > UINT64_MAX - rhs) {
        return false;
    }
    *result = lhs + rhs;
    return true;
}

// Subtract two uint64 values, returning false on underflow (leaving '*result' untouched)
WARN_UNUSED_RESULT static inline bool checked_sub_uint64(const uint64_t lhs, const uint64_t rhs, uint64_t* result)
{
    JADE_ASSERT(result);

    if (rhs > lhs) {
        return false;
    }
    *result = lhs - rhs;
    return true;
}

#endif /* UTIL_H_ */
