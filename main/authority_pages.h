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
} auth_req_kind_t;

typedef struct {
    auth_req_kind_t kind;
    uint32_t wallet;
    uint32_t generation; // REPLACE, EVERYDAY
    const char* context; // SHARE_KEY, SIGN, REPLACE
    size_t context_len;
    const char* message; // SIGN
    size_t message_len;
    const uint8_t* hash; // SIGN, REPLACE: the signed hash; its first 8 hex digits are shown (NULL: zeros)
} auth_request_t;

// Number of pages, 0 if any page cannot be shown in full (the device then refuses)
size_t auth_pages_count(const auth_request_t* req);
// Page i: title and body as NUL-terminated strings
bool auth_page(const auth_request_t* req, size_t i, char* title, size_t title_len, char* body, size_t body_len);

#endif /* AUTHORITY_PAGES_H_ */
