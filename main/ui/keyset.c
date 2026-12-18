#ifndef AMALGAMATED_BUILD
#include "../button_events.h"
#include "../jade_assert.h"
#include "../ui.h"

// The screens of key-set setup (docs/DESIGN.md): how many seeds, how each is kept, how a seed is replaced.
// The header button is always 'back'.

gui_activity_t* make_keyset_choice_activity(void)
{
    btn_data_t hdrbtns[] = { { .txt = "=", .font = JADE_SYMBOLS_16x16_FONT, .ev_id = BTN_KEYSET_BACK },
        { .txt = NULL, .font = GUI_DEFAULT_FONT, .ev_id = GUI_BUTTON_EVENT_NONE } };

    btn_data_t menubtns[] = { { .txt = "One seed", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_ONE },
        { .txt = "2 of 3", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_TWO_OF_THREE },
        { .txt = "Other", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_OTHER } };

    gui_activity_t* const act = make_menu_activity("Seeds", hdrbtns, 2, menubtns, 3);
    gui_set_activity_initial_selection(menubtns[0].btn);
    return act;
}

gui_activity_t* make_keyset_start_activity(void)
{
    btn_data_t hdrbtns[] = { { .txt = "=", .font = JADE_SYMBOLS_16x16_FONT, .ev_id = BTN_KEYSET_BACK },
        { .txt = NULL, .font = GUI_DEFAULT_FONT, .ev_id = GUI_BUTTON_EVENT_NONE } };

    btn_data_t menubtns[] = { { .txt = "New seeds", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_NEW },
        { .txt = "Restore seeds", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_RESTORE } };

    gui_activity_t* const act = make_menu_activity("Key set", hdrbtns, 2, menubtns, 2);
    gui_set_activity_initial_selection(menubtns[0].btn);
    return act;
}

// One seed: kept written down, or on the device only.  'title' says which seed and how many are needed.
gui_activity_t* make_keyset_seed_activity(const char* title)
{
    JADE_ASSERT(title);
    btn_data_t hdrbtns[] = { { .txt = "=", .font = JADE_SYMBOLS_16x16_FONT, .ev_id = BTN_KEYSET_BACK },
        { .txt = NULL, .font = GUI_DEFAULT_FONT, .ev_id = GUI_BUTTON_EVENT_NONE } };

    btn_data_t menubtns[] = { { .txt = "Write words down", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_WRITTEN },
        { .txt = "Device only", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_DEVICE_ONLY } };

    gui_activity_t* const act = make_menu_activity(title, hdrbtns, 2, menubtns, 2);
    gui_set_activity_initial_selection(menubtns[0].btn);
    return act;
}

// A replacement seed: new and written down, new and kept on the device only, or words entered
gui_activity_t* make_keyset_replace_activity(const char* title)
{
    JADE_ASSERT(title);
    btn_data_t hdrbtns[] = { { .txt = "=", .font = JADE_SYMBOLS_16x16_FONT, .ev_id = BTN_KEYSET_BACK },
        { .txt = NULL, .font = GUI_DEFAULT_FONT, .ev_id = GUI_BUTTON_EVENT_NONE } };

    btn_data_t menubtns[] = { { .txt = "New, write down", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_WRITTEN },
        { .txt = "New, device only", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_DEVICE_ONLY },
        { .txt = "Enter words", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_WORDS } };

    gui_activity_t* const act = make_menu_activity(title, hdrbtns, 2, menubtns, 3);
    gui_set_activity_initial_selection(menubtns[0].btn);
    return act;
}

// The passphrase of one seed with words: none, asked for at every unlock, or kept on the device
gui_activity_t* make_keyset_passphrase_activity(const char* title)
{
    JADE_ASSERT(title);
    btn_data_t hdrbtns[] = { { .txt = "=", .font = JADE_SYMBOLS_16x16_FONT, .ev_id = BTN_KEYSET_BACK },
        { .txt = NULL, .font = GUI_DEFAULT_FONT, .ev_id = GUI_BUTTON_EVENT_NONE } };

    btn_data_t menubtns[] = { { .txt = "None", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_PASS_NONE },
        { .txt = "Ask at unlock", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_PASS_ASK },
        { .txt = "Keep on device", .font = GUI_DEFAULT_FONT, .ev_id = BTN_KEYSET_PASS_KEEP } };

    gui_activity_t* const act = make_menu_activity(title, hdrbtns, 2, menubtns, 3);
    gui_set_activity_initial_selection(menubtns[0].btn);
    return act;
}
#endif // AMALGAMATED_BUILD
