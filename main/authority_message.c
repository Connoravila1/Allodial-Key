#ifndef AMALGAMATED_BUILD
#include "authority_message.h"

#include <stdio.h>
#include <string.h>

bool auth_is_context_char(const char c)
{
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == ':' || c == '/'
        || c == '@' || c == '-';
}

bool auth_context_valid(const char* context, const size_t len)
{
    if (!context || len == 0 || len > AUTH_CONTEXT_MAX_LEN) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if (!auth_is_context_char(context[i])) {
            return false;
        }
    }
    return true;
}

bool auth_message_valid(const char* message, const size_t len)
{
    if (!message || len == 0 || len > AUTH_MESSAGE_MAX_LEN) {
        return false;
    }
    if (message[0] == ' ' || message[len - 1] == ' ') {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        const char c = message[i];
        if (c < 0x20 || c > 0x7e) {
            return false;
        }
        if (i && c == ' ' && message[i - 1] == ' ') {
            return false;
        }
    }
    return true;
}

bool auth_message_is_statement(const char* message, const size_t len)
{
    static const char* const firsts[] = { "sign up", "sign in", "contact", "chain", "swap" };
    if (!message) {
        return false;
    }
    for (size_t i = 0; i < sizeof(firsts) / sizeof(firsts[0]); ++i) {
        const size_t n = strlen(firsts[i]);
        if (len >= n && !memcmp(message, firsts[i], n) && (len == n || message[n] == ' ')) {
            return true;
        }
    }
    return false;
}

bool auth_address_valid(const char* address, const size_t len)
{
    if (!address || len == 0 || len > AUTH_ADDRESS_MAX_LEN) {
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        if ((unsigned char)address[i] < 0x21 || (unsigned char)address[i] > 0x7e) {
            return false;
        }
    }
    return true;
}

static void put_hex(char* out, const uint8_t* in, const size_t n)
{
    static const char digits[] = "0123456789abcdef";
    for (size_t i = 0; i < n; ++i) {
        out[2 * i] = digits[in[i] >> 4];
        out[2 * i + 1] = digits[in[i] & 15];
    }
    out[2 * n] = '\0';
}

size_t auth_signup_statement(char* out, const size_t out_len, const uint8_t* key_set, const uint8_t* everyday_pubkey,
    const uint32_t generation, const uint8_t challenge[AUTH_CHALLENGE_LEN])
{
    if (!out || !key_set || !everyday_pubkey || !challenge || generation > AUTH_GENERATION_MAX) {
        return 0;
    }
    char keys[65], everyday[65], chal[2 * AUTH_CHALLENGE_LEN + 1];
    put_hex(keys, key_set, 32);
    put_hex(everyday, everyday_pubkey, 32);
    put_hex(chal, challenge, AUTH_CHALLENGE_LEN);
    const int n = snprintf(out, out_len, "sign up keys %s everyday %s generation %u challenge %s", keys, everyday,
        (unsigned)generation, chal);
    return (n > 0 && (size_t)n < out_len && auth_message_valid(out, (size_t)n)) ? (size_t)n : 0;
}

size_t auth_swap_statement(char* out, const size_t out_len, const uint32_t slot, const uint8_t* curve_pubkey,
    const uint8_t* hash_pubkey, const uint32_t sequence)
{
    if (!out || !curve_pubkey || !hash_pubkey || slot < 1 || slot > AUTH_SLOTS_MAX || sequence > AUTH_SEQUENCE_MAX) {
        return 0;
    }
    char curve[65], hash[65];
    put_hex(curve, curve_pubkey, 32);
    put_hex(hash, hash_pubkey, 32);
    const int n = snprintf(out, out_len, "swap slot %u curve %s hash %s sequence %u", (unsigned)slot, curve, hash,
        (unsigned)sequence);
    return (n > 0 && (size_t)n < out_len && auth_message_valid(out, (size_t)n)) ? (size_t)n : 0;
}

size_t auth_chain_statement(char* out, const size_t out_len, const uint32_t generation, const uint32_t series,
    const uint8_t* anchor, const uint32_t length)
{
    if (!out || !anchor || generation > AUTH_GENERATION_MAX || series > AUTH_SEQUENCE_MAX || length == 0
        || length > AUTH_CHAIN_LENGTH_MAX) {
        return 0;
    }
    char hex[65];
    put_hex(hex, anchor, 32);
    const int n = snprintf(out, out_len, "chain generation %u series %u anchor %s length %u", (unsigned)generation,
        (unsigned)series, hex, (unsigned)length);
    return (n > 0 && (size_t)n < out_len && auth_message_valid(out, (size_t)n)) ? (size_t)n : 0;
}

size_t auth_contact_statement(
    char* out, const size_t out_len, const char* address, const size_t address_len, const uint32_t sequence)
{
    if (!out || sequence > AUTH_SEQUENCE_MAX || (address && !auth_address_valid(address, address_len))) {
        return 0;
    }
    const int n = address ? snprintf(out, out_len, "contact %.*s sequence %u", (int)address_len, address,
                                (unsigned)sequence)
                          : snprintf(out, out_len, "contact none sequence %u", (unsigned)sequence);
    return (n > 0 && (size_t)n < out_len && auth_message_valid(out, (size_t)n)) ? (size_t)n : 0;
}
#endif // AMALGAMATED_BUILD
