#ifndef AUTHORITY_PAGES_H_
#define AUTHORITY_PAGES_H_

// The text of every screen the user sees before the device shares a key or
// signs.  The user steps through all pages before the accept button appears.
// No device dependencies: built and checked on the host too.

#include "authority_message.h"

#define AUTH_PAGE_TITLE_MAX 20
#define AUTH_PAGE_BODY_MAX 100

// Text area every page must fit, in pixels and lines of the default font
// (DejaVuSans18, 18 px).  Smallest supported screen: 240x135, the message
// area below the title bar, less the 2 px side margins and a safety margin.
#define AUTH_TEXT_WIDTH 228
#define AUTH_TEXT_LINES 5

// Lines 'len' bytes of 's' take when drawn (SIZE_MAX if any byte cannot be drawn)
size_t auth_text_lines(const char* s, size_t len);
bool auth_text_fits(const char* s, size_t len);

typedef enum {
    AUTH_REQ_SHARE_KEY, // owner public key for (wallet, context)
    AUTH_REQ_SIGN, // owner signature on (context, message)
    AUTH_REQ_REPLACE, // owner signature replacing the everyday key for context with generation g
    AUTH_REQ_WATCHONLY, // the wallet's watch-only key
    AUTH_REQ_EVERYDAY, // the wallet's everyday branch for generation g
    AUTH_REQ_SIGNUP, // owner signature creating an account at context, with the everyday key of generation g
    AUTH_REQ_CHAIN, // owner signature registering a sign-in chain at context
    AUTH_REQ_CONTACT, // owner signature setting or removing the contact address at context
    AUTH_REQ_SWAP, // owner signature putting the keys of the seed now in a slot in place of its old ones at context
} auth_req_kind_t;

typedef struct {
    auth_req_kind_t kind;
    uint32_t wallet;
    uint32_t generation; // REPLACE, EVERYDAY, SIGNUP, CHAIN
    const char* context; // SHARE_KEY, SIGN, REPLACE, SIGNUP, CHAIN, CONTACT
    size_t context_len;
    const char* message; // SIGN
    size_t message_len;
    const uint8_t* hash; // SIGN, REPLACE, SIGNUP, CHAIN, CONTACT: the signed hash; its first 8 hex digits are shown (NULL: zeros)
    const uint8_t* challenge; // SIGNUP: AUTH_CHALLENGE_LEN bytes, shown in full
    uint32_t series; // CHAIN
    uint32_t length; // CHAIN
    uint32_t sequence; // CONTACT
    const char* address; // CONTACT: NULL removes the contact address
    size_t address_len;
    // The key set (docs/DESIGN.md).  With 'slots' (n) 1 or 0 these are not shown and a request reads as it
    // always has; with more, every request that signs says "m of n" and which seeds sign, SHARE_KEY and
    // WATCHONLY say which seed, EVERYDAY says it gives one branch per seed
    uint8_t slots; // n
    uint8_t threshold; // m
    uint8_t slot; // SHARE_KEY, WATCHONLY, SWAP: the seed's slot (1 to n)
    uint8_t signers[AUTH_SLOTS_MAX]; // the slots that sign, in order
    uint8_t signer_count;
    // The old seeds (docs/DESIGN.md): bit slot - 1 is set for each signer whose old seed signs, and for SHARE_KEY
    // the slot's key is the old seed's.  A request with none reads as it always has; with one, a page says so
    // (also for a single seed).  Always a subset of the signers, and none for a sign-up.
    uint16_t old;
} auth_request_t;

// Number of pages, 0 if any page cannot be shown in full (the device then refuses)
size_t auth_pages_count(const auth_request_t* req);
// Page i: title and body as NUL-terminated strings
bool auth_page(const auth_request_t* req, size_t i, char* title, size_t title_len, char* body, size_t body_len);

#endif /* AUTHORITY_PAGES_H_ */
