#ifndef AUTHORITY_PAGES_H_
#define AUTHORITY_PAGES_H_

// The text of every screen the user sees before signing a statement.
// The user steps through all pages before the accept button appears.
// No device dependencies: built and checked on the host too.

#include "authority_statement.h"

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

// Number of pages for a statement (the last is the confirm page)
size_t auth_pages_count(const auth_statement_t* s);

// True only if every page fits the screen in full.  The device refuses to
// sign a statement for which this is false.
bool auth_pages_displayable(const auth_statement_t* s);

// Write page 'i' (0-based).  'hash' is the statement id: its first 8 hex
// digits appear on the confirm page so the host can show the same id.
// Returns false if i is out of range, a buffer is too small, or any page
// does not fit.
bool auth_page(const auth_statement_t* s, const uint8_t hash[32], size_t i, char* title, size_t title_len, char* body,
    size_t body_len);

// "YYYY-MM-DD\nHH:MM:SS UTC" for a unix time (exposed for tests)
bool auth_format_time(uint64_t t, char* buf, size_t len);

// Pages of the key-sharing confirmation (0 if they cannot be displayed)
size_t auth_share_key_pages_count(const char* context, size_t context_len, uint32_t index);
bool auth_share_key_page(const char* context, size_t context_len, uint32_t index, size_t i, char* title,
    size_t title_len, char* body, size_t body_len);

#endif /* AUTHORITY_PAGES_H_ */
