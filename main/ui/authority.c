#ifndef AMALGAMATED_BUILD
#include "../authority_pages.h"
#include "../button_events.h"
#include "../ui.h"
#include "jade_assert.h"

#include <stdio.h>

// One screen per page.  Reject is always available; the accept button only
// appears on the last page, so the user has stepped through every page first.
// On the last page the reject button starts selected, so accepting always
// takes a deliberate move.
// As in Jade's own signing flows, the page activities are freed together when
// the dashboard redisplays after the request.  (Freeing each page as soon as
// it is left races the GUI task's queued repaints of that page.)
static bool show_page(const char* title, const char* body, const bool last)
{
    // Reject is a plain "X", not Jade's back arrow: there is no going back a
    // page, and an arrow would invite a press meant as "previous page"
    btn_data_t hdrbtns[] = { { .txt = "X", .font = GUI_DEFAULT_FONT, .ev_id = BTN_AUTH_REJECT },
        { .txt = ">", .font = JADE_SYMBOLS_16x16_FONT, .ev_id = BTN_AUTH_NEXT } };
    if (last) {
        hdrbtns[1].txt = "S";
        hdrbtns[1].font = VARIOUS_SYMBOLS_FONT;
        hdrbtns[1].ev_id = BTN_AUTH_ACCEPT;
    }

    const char* message[] = { body };
    gui_activity_t* const act = make_show_message_activity(message, 1, title, hdrbtns, 2, NULL, 0);
    gui_set_activity_initial_selection(hdrbtns[last ? 0 : 1].btn);
    gui_set_current_activity(act);

    const int32_t ci_default = last ? BTN_AUTH_ACCEPT : BTN_AUTH_NEXT;
    while (true) {
        const int32_t ev_id = gui_activity_wait_button(act, ci_default);
        if (ev_id == BTN_AUTH_REJECT) {
            return false;
        }
        if (ev_id == (last ? BTN_AUTH_ACCEPT : BTN_AUTH_NEXT)) {
            return true;
        }
    }
}

static bool numbered_title(const char* title, const size_t i, const size_t n, char* out, const size_t out_len)
{
    const int ret = snprintf(out, out_len, "%s %u/%u", title, (unsigned)(i + 1), (unsigned)n);
    return ret > 0 && (size_t)ret < out_len;
}

// The caller must have checked auth_message_pages_count() > 0
bool show_authority_message_activity(const char* context, const size_t context_len, const uint32_t index,
    const char* message, const size_t message_len, const uint8_t hash[32])
{
    JADE_ASSERT(context);
    JADE_ASSERT(message);
    JADE_ASSERT(hash);

    const size_t n = auth_message_pages_count(context, context_len, index, message, message_len);
    JADE_ASSERT(n >= 2);
    for (size_t i = 0; i < n; ++i) {
        char title[AUTH_PAGE_TITLE_MAX + 1];
        char body[AUTH_PAGE_BODY_MAX + 1];
        char numbered[AUTH_PAGE_TITLE_MAX + 12];
        JADE_ASSERT(auth_message_page(
            context, context_len, index, message, message_len, hash, i, title, sizeof(title), body, sizeof(body)));
        JADE_ASSERT(numbered_title(title, i, n, numbered, sizeof(numbered)));
        if (!show_page(numbered, body, i + 1 == n)) {
            return false;
        }
    }
    return true;
}

// The caller must have checked auth_share_key_pages_count() > 0
bool show_authority_share_key_activity(const char* context, const size_t context_len, const uint32_t index)
{
    JADE_ASSERT(context);
    const size_t n = auth_share_key_pages_count(context, context_len, index);
    JADE_ASSERT(n >= 2);
    for (size_t i = 0; i < n; ++i) {
        char title[AUTH_PAGE_TITLE_MAX + 1];
        char body[AUTH_PAGE_BODY_MAX + 1];
        char numbered[AUTH_PAGE_TITLE_MAX + 12];
        JADE_ASSERT(auth_share_key_page(context, context_len, index, i, title, sizeof(title), body, sizeof(body)));
        JADE_ASSERT(numbered_title(title, i, n, numbered, sizeof(numbered)));
        if (!show_page(numbered, body, i + 1 == n)) {
            return false;
        }
    }
    return true;
}
#endif // AMALGAMATED_BUILD
