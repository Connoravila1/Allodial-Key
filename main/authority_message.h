#ifndef AUTHORITY_MESSAGE_H_
#define AUTHORITY_MESSAGE_H_

// What the device signs: a text message, for a context, with that context's
// owner key.  No device dependencies: built and checked on the host too.
//
// context  1-64 chars of [a-z0-9._:/@-], names who the key is for
// message  1-512 chars of printable ASCII (no line breaks), no space at the
//          start or end and no two spaces together, so every space is
//          visible on screen (the device breaks lines only between two
//          non-space characters)

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AUTH_CONTEXT_MAX_LEN 64
#define AUTH_INDEX_MAX 0x7fffffffu // wallets
#define AUTH_MESSAGE_MAX_LEN 512

// Counters the device will sign.  A recognizer refuses a counter that has run
// to the top of its own range, so the device stays far below any such ceiling:
// a counter pushed to its maximum would end the account's ability to change.
#define AUTH_GENERATION_MAX 1023u // everyday key generations: 0 to 1023
#define AUTH_SEQUENCE_MAX 1048576u // contact sequences and chain series: up to 2^20
#define AUTH_CHAIN_LENGTH_MAX 10000u // positions in a sign-in chain
#define AUTH_CHALLENGE_LEN 16
#define AUTH_SLOTS_MAX 15 // seeds in a key set
#define AUTH_ADDRESS_MAX_LEN 256 // a contact address: printable ASCII, no space

bool auth_is_context_char(char c);
bool auth_context_valid(const char* context, size_t len);
bool auth_message_valid(const char* message, size_t len);

// True if the text begins with the first words of a statement the protocol
// defines (docs/PROTOCOL.md): 'sign up', 'sign in', 'contact', 'chain', 'swap'.  The
// device signs those only through the requests that build them itself.
bool auth_message_is_statement(const char* message, size_t len);

bool auth_address_valid(const char* address, size_t len);

// The statements of docs/PROTOCOL.md, composed here from values the device
// derived itself.  Each writes a NUL-terminated message into 'out' (of 'out_len'
// bytes, AUTH_MESSAGE_MAX_LEN + 1 is always enough) and returns its length, or
// 0 if an input is out of range.  The key set, the keys and
// the anchor are 32 bytes each.
size_t auth_signup_statement(char* out, size_t out_len, const uint8_t* key_set, const uint8_t* everyday_pubkey,
    uint32_t generation, const uint8_t challenge[AUTH_CHALLENGE_LEN]);
// "swap slot <i> curve <hex> hash <hex> sequence <n>": slot i (1 to 15) now holds this key pair
size_t auth_swap_statement(char* out, size_t out_len, uint32_t slot, const uint8_t* curve_pubkey,
    const uint8_t* hash_pubkey, uint32_t sequence);
size_t auth_chain_statement(
    char* out, size_t out_len, uint32_t generation, uint32_t series, const uint8_t* anchor, uint32_t length);
// 'address' NULL removes the contact ("contact none sequence n")
size_t auth_contact_statement(
    char* out, size_t out_len, const char* address, size_t address_len, uint32_t sequence);

#endif /* AUTHORITY_MESSAGE_H_ */
