#include <sdkconfig.h>

// The air-gap QR transport exists only on boards with a camera
#if !defined(AMALGAMATED_BUILD) && defined(CONFIG_HAS_CAMERA)
#include "../button_events.h"
#include "../jade_assert.h"
#include "../ui.h"

static void make_qrcode(gui_view_node_t* parent, Icon* icons, const size_t num_icons, const size_t frames_per_qr_icon)
{
    // qrcodes are a background fill node with the icon node on top
    gui_view_node_t* fill;
    gui_make_fill(&fill, TFT_BLACK, FILL_QR, parent);

    gui_view_node_t* icon;
    gui_make_icon_animation(&icon, fill, TFT_BLACK, &TFT_WHITE, icons, num_icons, frames_per_qr_icon);
    gui_set_align(icon, GUI_ALIGN_CENTER, GUI_ALIGN_MIDDLE);
    gui_set_icon_to_qr(icon);
}


// NOTE: 'icons' passed in here must be heap-allocated as the gui element takes ownership
gui_activity_t* make_show_qr_activity(const char* message[], const size_t message_size, Icon* icons,
    const size_t num_icons, const size_t frames_per_qr_icon, const bool show_options_button)
{
    JADE_ASSERT(message);
    JADE_ASSERT(message_size < 4);
    JADE_ASSERT(icons);
    JADE_ASSERT(num_icons);
    JADE_ASSERT(frames_per_qr_icon || num_icons == 1);

    gui_activity_t* const act = gui_make_activity();

    gui_view_node_t* hsplit;
    gui_make_hsplit(&hsplit, GUI_SPLIT_RELATIVE, 2, 44, 56);
    gui_set_parent(hsplit, act->root_node);
    gui_view_node_t* node;

    // LHS
    {
        gui_view_node_t* vsplit;
        gui_make_vsplit(&vsplit, GUI_SPLIT_RELATIVE, 3, 20, 56, 24);
        gui_set_parent(vsplit, hsplit);

        // back button, space, brightness button
        btn_data_t hdrbtns[] = {
            { .txt = "S", .font = VARIOUS_SYMBOLS_FONT, .ev_id = BTN_QR_DISPLAY_EXIT, .borders = GUI_BORDER_ALL },
            { .txt = NULL, .font = GUI_DEFAULT_FONT, .ev_id = GUI_BUTTON_EVENT_NONE },
            { .txt = "P", .font = JADE_SYMBOLS_16x16_FONT, .ev_id = BTN_QR_BRIGHTNESS, .borders = GUI_BORDER_ALL }
        };

        add_buttons(vsplit, UI_ROW, hdrbtns, 3); // 44 (hsplit) / 3 == 14 - almost 15 so ok

        // text label
        gui_view_node_t* text_parent = vsplit;
        if (message_size > 1) {
            text_parent = make_even_split(UI_COLUMN, message_size);
            const size_t tbpad = ((3 - message_size) * 12) + 8;
            gui_set_padding(text_parent, GUI_MARGIN_TWO_VALUES, tbpad, 2);
            gui_set_parent(text_parent, vsplit);
        }
        for (size_t i = 0; i < message_size; ++i) {
            gui_make_text(&node, message[i], TFT_WHITE);
            gui_set_parent(node, text_parent);
            gui_set_align(node, GUI_ALIGN_CENTER, GUI_ALIGN_MIDDLE);
        }

        // Buttons, optionally options
        if (show_options_button) {
            btn_data_t ftrbtn
                = { .txt = "Options", .font = GUI_DEFAULT_FONT, .ev_id = BTN_QR_OPTIONS, .borders = GUI_BORDER_TOP };
            add_buttons(vsplit, UI_ROW, &ftrbtn, 1);
        }
    }

    // RHS - QR icons
    make_qrcode(hsplit, icons, num_icons, frames_per_qr_icon);

    return act;
}

#endif // !AMALGAMATED_BUILD && CONFIG_HAS_CAMERA
