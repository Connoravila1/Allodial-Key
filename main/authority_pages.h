#ifndef AUTHORITY_PAGES_H_
#define AUTHORITY_PAGES_H_

// The text of every screen the user sees before sharing a key or signing.
// The user steps through all pages before the accept button appears.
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

// Pages for signing 'message'; 'hash' is the signed hash, whose first 8 hex
// digits appear on the confirm page.  Count is 0 if any page cannot be shown
// in full (never the case for valid inputs; the device checks anyway).
size_t auth_message_pages_count(
    const char* context, size_t context_len, uint32_t index, const char* message, size_t message_len);
bool auth_message_page(const char* context, size_t context_len, uint32_t index, const char* message,
    size_t message_len, const uint8_t hash[32], size_t i, char* title, size_t title_len, char* body, size_t body_len);

// Pages for sharing the key of a context
size_t auth_share_key_pages_count(const char* context, size_t context_len, uint32_t index);
bool auth_share_key_page(const char* context, size_t context_len, uint32_t index, size_t i, char* title,
    size_t title_len, char* body, size_t body_len);

#endif /* AUTHORITY_PAGES_H_ */
