#ifndef AMALGAMATED_BUILD
#include "../ble/ble.h"
#include "../airgap.h"
#include "../button_events.h"
#include "../display.h"
#include "../input.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../power.h"
#include "../process.h"
#include "../random.h"
#include "../sensitive.h"
#include "../serial.h"
#include "../storage.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../utils/event.h"
#include "../utils/malloc_ext.h"
#include "../utils/network.h"
#include "../utils/util.h"
#include "../utils/wally_ext.h"
#include <esp_app_desc.h>
#include <esp_system.h>
#ifdef CONFIG_HEAP_TRACING
#include <esp_heap_trace.h>
#endif

#include "process_utils.h"

#include <sodium/utils.h>
#include <time.h>

// The connection interface selected during initialisation (serial only)
static jade_msg_source_t initialisation_source = SOURCE_NONE;
static bool show_connect_screen = false;

// The dynamic home screen menu
#define HOME_SCREEN_TYPE_UNINIT 0
#define HOME_SCREEN_TYPE_LOCKED 1
#define HOME_SCREEN_TYPE_ACTIVE 2
#define HOME_SCREEN_TYPE_NUM_STATES 3

static uint8_t home_screen_type = 0;
static uint8_t home_screen_menu_item = 0;

home_menu_entry_t home_screen_selected_entry;
home_menu_entry_t home_screen_next_entry;

typedef struct {
    const char* symbol;
    const char* text;
    const uint32_t btn_id;
} home_menu_item_t;

// Menus for the HOME_SCREEN_TYPE_XXX values above
#ifdef CONFIG_HAS_CAMERA
#define NUM_HOME_SCREEN_MENU_ENTRIES 3
#else
#define NUM_HOME_SCREEN_MENU_ENTRIES 2
#endif

static const home_menu_item_t home_menu_items[HOME_SCREEN_TYPE_NUM_STATES][NUM_HOME_SCREEN_MENU_ENTRIES] = {
    // Uninitialised
    { { .symbol = "1", .text = "Set Up", .btn_id = BTN_INITIALIZE },
#ifdef CONFIG_HAS_CAMERA
        { .symbol = "2", .text = "Air gap (QR)", .btn_id = BTN_AIRGAP },
#endif
        { .symbol = "3", .text = "Options", .btn_id = BTN_SETTINGS } },

    // Initialised/Locked
    { { .symbol = "5", .text = "Ready", .btn_id = BTN_CONNECT },
#ifdef CONFIG_HAS_CAMERA
        { .symbol = "2", .text = "Air gap (QR)", .btn_id = BTN_AIRGAP },
#endif
        { .symbol = "3", .text = "Options", .btn_id = BTN_SETTINGS } },

    // Active/Unlocked/Ready
    { { .symbol = "4", .text = "Session", .btn_id = BTN_SESSION },
#ifdef CONFIG_HAS_CAMERA
        { .symbol = "2", .text = "Air gap (QR)", .btn_id = BTN_AIRGAP },
#endif
        { .symbol = "3", .text = "Options", .btn_id = BTN_SETTINGS } }
};

// The device name and running firmware info, loaded at startup
static const char* device_name;

// The mac-id and running firmware-info, loaded at startup in main.c
extern esp_app_desc_t running_app_info;
extern uint8_t macid[6];

// Flag set when main thread is busy processing a message or awaiting user menu navigation
#define MAIN_THREAD_ACTIVITY_NONE 0
#define MAIN_THREAD_ACTIVITY_MESSAGE 1
#define MAIN_THREAD_ACTIVITY_UI_MENU 2
uint32_t main_thread_action = MAIN_THREAD_ACTIVITY_NONE;

// Functional actions
#ifdef CONFIG_DEBUG_MODE
void debug_set_mnemonic_process(void* process_ptr);
void debug_clean_reset_process(void* process_ptr);
#ifdef CONFIG_DEBUG_UNATTENDED_CI
void debug_set_pin_process(void* process_ptr);
#endif
bool debug_selfcheck(jade_process_t* process);
#endif
void auth_user_process(void* process_ptr);
void authority_get_pubkey_process(void* process_ptr);
void authority_sign_process(void* process_ptr);
void authority_get_watchonly_process(void* process_ptr);
void authority_get_everyday_process(void* process_ptr);
void authority_replace_process(void* process_ptr);
void authority_signup_process(void* process_ptr);
void authority_chain_process(void* process_ptr);
void authority_contact_process(void* process_ptr);
void authority_swap_process(void* process_ptr);
void authority_get_keyset_process(void* process_ptr);
void authority_add_holder_process(void* process_ptr);
void authority_remove_holder_process(void* process_ptr);
void authority_list_holders_process(void* process_ptr);

// Home screen
gui_activity_t* make_home_screen_activity(const char* device_name, const char* firmware_version,
    home_menu_entry_t* selected_entry, home_menu_entry_t* next_entry, gui_view_node_t** status_light,
    gui_view_node_t** status_text, gui_view_node_t** label);

// Temporary screens while connecting
gui_activity_t* make_connect_activity(void);
gui_activity_t* make_connect_to_activity(const char* device_name);

// GUI screens
gui_activity_t* make_startup_options_activity(void);
gui_activity_t* make_uninitialised_settings_activity(void);
gui_activity_t* make_locked_settings_activity(void);
gui_activity_t* make_unlocked_settings_activity(bool has_old);

gui_activity_t* make_device_settings_activity(void);
gui_activity_t* make_prefs_settings_activity(bool initialised_and_locked);
gui_activity_t* make_display_settings_activity(void);
gui_activity_t* make_info_activity(const char* fw_version);
gui_activity_t* make_device_info_activity(void);

gui_activity_t* make_storage_stats_activity(size_t entries_used, size_t entries_free);

gui_activity_t* make_wallet_erase_pin_info_activity(void);
gui_activity_t* make_wallet_erase_pin_options_activity(gui_view_node_t** pin_text);

gui_activity_t* make_bip39_passphrase_prefs_activity(
    gui_view_node_t** frequency_textbox, gui_view_node_t** method_textbox);

gui_activity_t* make_session_activity(void);

// Wallet initialisation functions
bool derive_keychain(bool temporary_restore, const char* mnemonic);
void initialise_with_mnemonic(bool temporary_restore);

// Replace one seed of the key set (keyset_setup.c)
void keyset_replace_seed(void);
void keyset_remove_old_seed(void);

// Version info reply
void build_version_info_reply(const void* ctx, CborEncoder* container);

// Set flag to change PIN on next successful unlock
void set_request_change_pin(bool change_pin);

static void process_get_version_info_request(jade_process_t* process)
{
    ASSERT_CURRENT_MESSAGE(process, "get_version_info");

    uint8_t buf[1024];
    jade_process_reply_to_message_result(
        &process->ctx, buf, sizeof(buf), &process->ctx.source, build_version_info_reply);
}

// Home screen/menu update
static void update_home_screen(gui_view_node_t* status_light, gui_view_node_t* status_text, gui_view_node_t* label)
{
    if (home_screen_type == HOME_SCREEN_TYPE_ACTIVE) {
        gui_set_color(status_light, gui_get_highlight_color());
        gui_update_text(status_light, keychain_has_temporary() ? "N" : "J"); // Clock or Filled circle
        gui_update_text(status_text, "Active");

        // Wallet fingerprint in uppercase hex
        char* fphex = NULL;
        uint8_t fingerprint[BIP32_KEY_FINGERPRINT_LEN];
        memcpy(fingerprint, keychain_get()->xpriv.hash160, sizeof(fingerprint));
        JADE_WALLY_VERIFY(wally_hex_from_bytes(fingerprint, sizeof(fingerprint), &fphex));
        map_string(fphex, safe_toupper);
        gui_update_text(label, fphex);
        JADE_WALLY_VERIFY(wally_free_string(fphex));
    } else if (home_screen_type == HOME_SCREEN_TYPE_LOCKED) {
        gui_set_color(status_light, TFT_LIGHTGREY);
        gui_update_text(status_light, "J"); // Filled circle
        gui_update_text(status_text, "Initialized");
        gui_update_text(label, running_app_info.version);
    } else if (home_screen_type == HOME_SCREEN_TYPE_UNINIT) {
        gui_set_color(status_light, GUI_BLOCKSTREAM_BUTTONBORDER_GREY);
        gui_update_text(status_light, "J"); // Filled circle
        gui_update_text(status_text, "Uninitialized");
        gui_update_text(label, running_app_info.version);
    } else {
        JADE_ASSERT_MSG(false, "Unexpected home screen type: %u", home_screen_type);
    }
}

static const home_menu_item_t* get_selected_home_screen_menu_item(const home_menu_item_t** next_item)
{
    // next_item is optional
    const size_t nbtns = sizeof(home_menu_items[0]) / sizeof(home_menu_items[0][0]);
    JADE_ASSERT(home_screen_type < sizeof(home_menu_items) / sizeof(home_menu_items[0]));
    JADE_ASSERT(home_screen_menu_item < nbtns);

    const home_menu_item_t* const menu_item = &home_menu_items[home_screen_type][home_screen_menu_item];
    if (next_item) {
        const uint8_t next_index = (home_screen_menu_item + 1) % nbtns;
        *next_item = &home_menu_items[home_screen_type][next_index];
    }
    return menu_item;
}

static void update_home_screen_menu_entry(home_menu_entry_t* entry, const home_menu_item_t* item)
{
    JADE_ASSERT(entry);
    JADE_ASSERT(item);

    gui_update_text(entry->symbol, item->symbol);
    gui_update_text(entry->text, item->text);
}

static void update_home_screen_menu(void)
{
    const home_menu_item_t* next_item = NULL;
    const home_menu_item_t* selected_item = get_selected_home_screen_menu_item(&next_item);
    update_home_screen_menu_entry(&home_screen_selected_entry, selected_item);
    update_home_screen_menu_entry(&home_screen_next_entry, next_item);
}

// Function to print a pin into a char buffer.
// Assumes each pin component value is a single digit.
// NOTE: the passed buffer must be large enough.
// (In normal circumstances that should be DIGIT_ENTRY_SIZE digits)
static void format_pin(char* buf, const uint8_t buf_len, const uint8_t* pin, const size_t pin_len)
{
    JADE_ASSERT(pin_len == DIGIT_ENTRY_SIZE);
    JADE_ASSERT(buf_len > pin_len);

    for (int i = 0; i < pin_len; ++i) {
        JADE_ASSERT(pin[i] < 10);
        const int ret = snprintf(buf++, buf_len - i, "%d", pin[i]);
        JADE_ASSERT(ret == 1);
    }
}

// Unpack entropy bytes from message and add to random generator
static void process_add_entropy_request(jade_process_t* process)
{
    const uint8_t* entropy = NULL;
    size_t written = 0;

    ASSERT_CURRENT_MESSAGE(process, "add_entropy");
    GET_MSG_PARAMS(process);

    rpc_get_bytes_ptr("entropy", &params, &entropy, &written);

    if (!written) {
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract valid entropy bytes from parameters");
        goto cleanup;
    }

    // Feed received entropy into the random generator
    refeed_entropy(entropy, written);
    jade_process_reply_to_message_ok(process);

cleanup:
    return;
}

// Set the current time epoch value
static void process_set_epoch_request(jade_process_t* process)
{
    ASSERT_CURRENT_MESSAGE(process, "set_epoch");
    GET_MSG_PARAMS(process);

    const char* errmsg = NULL;
    const int errcode = params_set_epoch_time(&params, &errmsg);
    if (errcode) {
        jade_process_reject_message(process, errcode, errmsg);
        goto cleanup;
    }

    jade_process_reply_to_message_ok(process);

cleanup:
    return;
}

// Logout of jade hww, clear all key material
static void process_logout_request(jade_process_t* process)
{
    ASSERT_CURRENT_MESSAGE(process, "logout");

    if (keychain_get() && !KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process)) {
        // Reject the message as hw not unlocked on this source
        jade_process_reject_message(
            process, CBOR_RPC_HW_LOCKED, "Cannot process message - hardware not unlocked by this source");
        return;
    }

    keychain_clear();
    jade_process_reply_to_message_ok(process);
}

// method_name should be a string literal - or at least non-null and nul terminated
#define IS_METHOD(method_name) (!strncmp(method, method_name, method_len) && strlen(method_name) == method_len)

// Message dispatcher - expects valid cbor messages, routed by 'method'
static void dispatch_message(jade_process_t* process)
{
    ASSERT_HAS_CURRENT_MESSAGE(process);
    JADE_ASSERT(process->ctx.cbor);
    JADE_ASSERT(process->ctx.cbor_len);

    size_t method_len = 0;
    const char* method = NULL;
    rpc_get_method(&process->ctx.value, &method, &method_len);
    JADE_ASSERT(method_len != 0);

    TaskFunction_t task_function = NULL;

    JADE_LOGD("dashboard dispatching message method='%.*s'", method_len, method);

    // Methods available before user is authorised
#ifdef CONFIG_HAS_CAMERA
    if (process->ctx.source == SOURCE_QR && !airgap_method_allowed(method, method_len)) {
        // The air-gap source is limited to the methods it needs
        jade_process_reject_message(process, CBOR_RPC_UNKNOWN_METHOD, "Not available over QR");
    } else
#endif
    if (IS_METHOD("get_version_info")) {
        JADE_LOGD("Received request for version");
        process_get_version_info_request(process);
    } else if (IS_METHOD("add_entropy")) {
        JADE_LOGD("Received external entropy message");
        process_add_entropy_request(process);
    } else if (IS_METHOD("set_epoch")) {
        JADE_LOGD("Received set-epoch message");
        process_set_epoch_request(process);
    } else if (IS_METHOD("logout")) {
        JADE_LOGD("Received logout message");
        process_logout_request(process);
    } else if (IS_METHOD("auth_user")) {
        JADE_LOGD("Received auth-user request");
        task_function = auth_user_process;
    } else if (IS_METHOD("cancel")) {
        // 'cancel' is completely ignored (as nothing is 'in-progress' to cancel)
        JADE_LOGD("Received 'cancel' request - no-op");
#ifdef CONFIG_DEBUG_MODE
    } else if (IS_METHOD("debug_selfcheck")) {
        // Time test run and return to caller
        const TickType_t start_time = xTaskGetTickCount();
        if (debug_selfcheck(process)) {
            const TickType_t end_time = xTaskGetTickCount();
            const uint64_t elapsed_time_ms = (end_time - start_time) * portTICK_PERIOD_MS;

            uint8_t buf[64];
            jade_process_reply_to_message_result(
                &process->ctx, buf, sizeof(buf), &elapsed_time_ms, cbor_result_uint64_cb);
        } else {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "ERROR");
        }
#ifdef CONFIG_HAS_CAMERA
    } else if (IS_METHOD("debug_airgap_start")) {
        // Start the air-gap loop as the home screen's entry does, for tests that cannot navigate the menu
        if (airgap_session_active()) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Air-gap loop already running");
        } else {
            airgap_start();
            jade_process_reply_to_message_ok(process);
        }
#endif
    } else if (IS_METHOD("debug_clean_reset")) {
        task_function = debug_clean_reset_process;
    } else if (IS_METHOD("debug_set_mnemonic")) {
        task_function = debug_set_mnemonic_process;

#ifdef CONFIG_DEBUG_UNATTENDED_CI
    } else if (IS_METHOD("debug_set_pin")) {
        task_function = debug_set_pin_process;
#endif
#endif // CONFIG_DEBUG_MODE
    } else {
        // Methods only available after user authorised
        if (!KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process)) {
            // Reject the message as hw locked
            jade_process_reject_message(
                process, CBOR_RPC_HW_LOCKED, "Cannot process message - hardware locked or uninitialized");
        } else if (IS_METHOD("authority_get_pubkey")) {
            task_function = authority_get_pubkey_process;
        } else if (IS_METHOD("authority_sign")) {
            task_function = authority_sign_process;
        } else if (IS_METHOD("authority_get_watchonly")) {
            task_function = authority_get_watchonly_process;
        } else if (IS_METHOD("authority_get_everyday")) {
            task_function = authority_get_everyday_process;
        } else if (IS_METHOD("authority_replace")) {
            task_function = authority_replace_process;
        } else if (IS_METHOD("authority_signup")) {
            task_function = authority_signup_process;
        } else if (IS_METHOD("authority_chain")) {
            task_function = authority_chain_process;
        } else if (IS_METHOD("authority_contact")) {
            task_function = authority_contact_process;
        } else if (IS_METHOD("authority_get_keyset")) {
            task_function = authority_get_keyset_process;
        } else if (IS_METHOD("authority_swap")) {
            task_function = authority_swap_process;
        } else if (IS_METHOD("authority_add_holder")) {
            task_function = authority_add_holder_process;
        } else if (IS_METHOD("authority_remove_holder")) {
            task_function = authority_remove_holder_process;
        } else if (IS_METHOD("authority_list_holders")) {
            task_function = authority_list_holders_process;
        } else if (IS_METHOD("authority_holder") || IS_METHOD("authority_signature")) {
            // Methods we only expect as part of a multi-message protocol
            jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Unexpected method");
        } else {
            // Reject the message as unknown, and free message
            jade_process_reject_message(process, CBOR_RPC_UNKNOWN_METHOD, "Unknown method");
        }
    }

    if (task_function) {
        // Make new process object for the message
        jade_process_t task_process;
        init_jade_process(&task_process);
        jade_process_transfer_current_message(process, &task_process);

        // re-randomize secp256k1 ctx for this task
        jade_wally_randomize_secp_ctx();

        // Call the function
        task_function(&task_process);

        // Then clean up after the process has finished
        cleanup_jade_process(&task_process);

        // When the authentication process exits clear any initialisation-source.
        // Also set the 'connect screen' flag if it looks like the auth failed.
        if (task_function == auth_user_process) {
            show_connect_screen = (keychain_get() && keychain_get_userdata() == SOURCE_NONE);
            initialisation_source = SOURCE_NONE;
        }
    }
}

// Function to get user confirmation, then erase all flash memory.
static void offer_jade_reset(void)
{
    // Run 'Reset Jade?'  confirmation screen and wait for yes/no response
    const char* question[] = { "Reset and erase all", "PIN and wallet data?", "This cannot be undone!" };
    if (!await_yesno_activity_critical("Factory Reset", question, 3, false)) {
        // User decided against it
        return;
    }

    // Force user to confirm a random number
    uint8_t num[DIGIT_ENTRY_SIZE];
    for (int i = 0; i < DIGIT_ENTRY_SIZE; ++i) {
        num[i] = get_uniform_random_byte(10);
    }
    char pinstr[sizeof(num) + 1];
    format_pin(pinstr, sizeof(pinstr), num, sizeof(num));

    JADE_LOGI("User must enter: %s to reset all data", pinstr);

    char confirm_msg[64];
    const int ret = snprintf(confirm_msg, sizeof(confirm_msg), "Confirm reset: %s", pinstr);
    JADE_ASSERT(ret > 0 && ret < sizeof(confirm_msg));

    digit_entry_t digit_entry = { .entry_type = DIGIT_ENTRY_PIN, .initial_state = RANDOM, .digits_shown = true };
    make_digit_entry_activity(&digit_entry, "Reset device", confirm_msg);
    JADE_ASSERT(digit_entry.activity);
    JADE_STATIC_ASSERT(sizeof(num) == sizeof(digit_entry.digit));

    gui_set_current_activity(digit_entry.activity);
    if (!run_digit_entry_loop(&digit_entry)) {
        // User abandoned pin entry - continue to boot screen
        JADE_LOGI("User confirmation abandoned, not wiping data.");
        return;
    }

    format_pin(pinstr, sizeof(pinstr), digit_entry.digit, sizeof(digit_entry.digit));
    JADE_LOGI("User entered: %s", pinstr);

    if (!sodium_memcmp(num, digit_entry.digit, sizeof(num))) {
        // Correct - erase all jade non-volatile storage
        JADE_LOGI("User confirmed - erasing device data");
        if (storage_erase()) {
            // Erase succeeded, better reboot to re-initialise
            esp_restart();
        } else {
            // Erase failed ?    What can we do other than alert the user ?
            JADE_LOGE("Factory reset failed!");
            await_error_2("Unable to completely", "reset device.");
        }
    } else {
        // Incorrect - continue to boot screen
        JADE_LOGI("User confirmation number incorrect, not wiping data.");
        await_error_2("Confirmation number", "incorrect!");
    }
}

// Helper to initialise with mnemonic, and (if successful) show the 'connect' screen
// for the (serial) connection the user must now make.
static void initialise_wallet(const bool temporary_restore)
{
    initialise_with_mnemonic(temporary_restore);
    if (keychain_get()) {
        initialisation_source = SOURCE_SERIAL;
        show_connect_screen = true;
    }
}

static bool offer_temporary_wallet_login(void)
{
    const char* message[] = { "Do you want to", "temporarily log in with", "a recovery phrase?" };
    if (!await_continueback_activity(NULL, message, 3, true)) {
        // User decided against it
        return false;
    }

    // Initialise 'temporary' wallet
    const bool temporary_restore = true;
    initialise_wallet(temporary_restore);
    return true;
}

static void handle_change_pin(void)
{
    // Set flag to change pin on next successful auth/unlock
    const char* message[] = { "Change your PIN", "after unlocking?" };
    const bool change_pin = await_yesno_activity("Change PIN", message, 2, true);
    set_request_change_pin(change_pin);
}

static void set_wallet_erase_pin(void)
{
    JADE_LOGI("Requesting wallet-erase PIN");

    // Ask user to enter a wallet-erase pin
    digit_entry_t digit_entry = { .entry_type = DIGIT_ENTRY_PIN, .initial_state = RANDOM, .digits_shown = false };
    make_digit_entry_activity(&digit_entry, "Wallet-Erase PIN", "Different from main PIN");
    JADE_ASSERT(digit_entry.activity);

    while (true) {
        reset_digit_entry(&digit_entry, "Wallet-Erase PIN");
        gui_set_current_activity(digit_entry.activity);

        if (!run_digit_entry_loop(&digit_entry)) {
            // User abandoned pin entry
            JADE_LOGI("User abandoned setting wallet erase PIN");
            break;
        }

        // This is the first pin, copy it and clear screen fields
        uint8_t pin[sizeof(digit_entry.digit)];
        memcpy(pin, digit_entry.digit, sizeof(pin));
        reset_digit_entry(&digit_entry, "Confirm Erase PIN");

        // Ask user to re-enter PIN
        if (!run_digit_entry_loop(&digit_entry)) {
            // User abandoned second input - back to first ...
            continue;
        }

        // Check that the two pins are the same
        JADE_LOGD("Checking pins match");
        if (!sodium_memcmp(pin, digit_entry.digit, sizeof(pin))) {
            JADE_LOGI("Setting Wallet-Erase PIN");
            storage_set_wallet_erase_pin(digit_entry.digit, sizeof(digit_entry.digit));
            break;
        } else {
            // Pins mismatch - try again
            const char* message[] = { "Pin mismatch,", "please try again." };
            if (!await_continueback_activity(NULL, message, 2, true)) {
                // Abandon
                break;
            }
        }
    }
}

static void handle_wallet_erase_pin(void)
{
    gui_activity_t* act_info = make_wallet_erase_pin_info_activity();

    gui_view_node_t* pin_text = NULL;
    gui_activity_t* act_options = make_wallet_erase_pin_options_activity(&pin_text);
    JADE_ASSERT(pin_text);

    while (true) {
        // Add wallet erase pin confirmation screens
        uint8_t pin_erase[DIGIT_ENTRY_SIZE];
        gui_activity_t* act = NULL;
        if (storage_get_wallet_erase_pin(pin_erase, sizeof(pin_erase))) {
            char pinstr[sizeof(pin_erase) + 1];
            format_pin(pinstr, sizeof(pinstr), pin_erase, sizeof(pin_erase));
            gui_update_text(pin_text, pinstr);
            act = act_options;
        } else {
            act = act_info;
        }
        gui_set_current_activity(act);

        int32_t ev_id;
        if (gui_activity_wait_event(act, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0)) {
            if (ev_id == BTN_WALLET_ERASE_PIN_SET) {
                // User opted to set a new wallet-erasing PIN
                set_wallet_erase_pin();
            } else if (ev_id == BTN_WALLET_ERASE_PIN_DISABLE) {
                // User opted to disable/erase wallet-erasing PIN
                JADE_LOGI("Erasing Wallet-Erase PIN");
                storage_erase_wallet_erase_pin();

                await_message_2("Wallet-Erase PIN", "deleted");
            } else if (ev_id == BTN_WALLET_ERASE_PIN_EXIT) {
                // Done
                break;
            }
        }
    }
}

// Handle passphrase preferences
static inline const char* passphrase_frequency_desc_from_flags(const passphrase_freq_t freq, const bool shortname)
{
    return freq == PASSPHRASE_ALWAYS ? "Always Ask"
        : freq == PASSPHRASE_ONCE    ? (shortname ? "Next Login" : "Next Login Only")
                                     : "Disabled";
}
static inline const char* passphrase_method_desc_from_flags(const passphrase_type_t type)
{
    return type == PASSPHRASE_WORDLIST ? "WordList" : "Manual";
}

static void handle_passphrase_prefs()
{
    passphrase_freq_t freq = keychain_get_passphrase_freq();
    passphrase_type_t type = keychain_get_passphrase_type();

    // In some cases may need to use shorter names on smaller displays
    const bool menu_freq_shortname = CONFIG_DISPLAY_WIDTH < 320;
    const bool carousel_freq_shortname = false;

    gui_view_node_t* frequency_item = NULL;
    gui_view_node_t* method_item = NULL;
    gui_activity_t* const act = make_bip39_passphrase_prefs_activity(&frequency_item, &method_item);
    update_menu_item(frequency_item, "Frequency", passphrase_frequency_desc_from_flags(freq, menu_freq_shortname));
    update_menu_item(method_item, "Method", passphrase_method_desc_from_flags(type));
    gui_set_current_activity(act);

    gui_view_node_t* frequency_textbox = NULL;
    gui_activity_t* const act_freq = make_carousel_activity("Frequency", NULL, &frequency_textbox);
    gui_update_text(frequency_textbox, passphrase_frequency_desc_from_flags(freq, carousel_freq_shortname));

    gui_view_node_t* method_textbox = NULL;
    gui_activity_t* const act_method = make_carousel_activity("Method", NULL, &method_textbox);
    gui_update_text(method_textbox, passphrase_method_desc_from_flags(type));

    while (true) {
        // Show, and await button click
        gui_set_current_activity(act);

        int32_t ev_id = gui_activity_wait_button(act, BTN_PASSPHRASE_EXIT);
        if (ev_id == BTN_PASSPHRASE_FREQUENCY) {
            // Never -> Once -> Always -> Once ...
            gui_set_current_activity(act_freq);
            while (true) {
                gui_update_text(frequency_textbox, passphrase_frequency_desc_from_flags(freq, carousel_freq_shortname));
                if (gui_activity_wait_event(act_freq, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0)) {
                    if (ev_id == GUI_WHEEL_LEFT_EVENT) {
                        freq = (freq == PASSPHRASE_NEVER  ? PASSPHRASE_ALWAYS
                                : freq == PASSPHRASE_ONCE ? PASSPHRASE_NEVER
                                                          : PASSPHRASE_ONCE);
                    } else if (ev_id == GUI_WHEEL_RIGHT_EVENT) {
                        freq = (freq == PASSPHRASE_NEVER  ? PASSPHRASE_ONCE
                                : freq == PASSPHRASE_ONCE ? PASSPHRASE_ALWAYS
                                                          : PASSPHRASE_NEVER);
                    } else if (ev_id == gui_get_click_event()) {
                        // Done
                        break;
                    }
                }
            }
            update_menu_item(
                frequency_item, "Frequency", passphrase_frequency_desc_from_flags(freq, menu_freq_shortname));
        } else if (ev_id == BTN_PASSPHRASE_METHOD) {
            gui_set_current_activity(act_method);
            while (true) {
                gui_update_text(method_textbox, passphrase_method_desc_from_flags(type));
                if (gui_activity_wait_event(act_method, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0)) {
                    if (ev_id == GUI_WHEEL_LEFT_EVENT || ev_id == GUI_WHEEL_RIGHT_EVENT) {
                        type = (type == PASSPHRASE_FREETEXT ? PASSPHRASE_WORDLIST : PASSPHRASE_FREETEXT);
                    } else if (ev_id == gui_get_click_event()) {
                        // Done
                        break;
                    }
                }
            }
            update_menu_item(method_item, "Method", passphrase_method_desc_from_flags(type));
        } else if (ev_id == BTN_PASSPHRASE_EXIT) {
            // Done
            break;
        }
    }

    // If user updated the passphrase settings, save the new settings
    if (freq != keychain_get_passphrase_freq() || type != keychain_get_passphrase_type()) {
        keychain_set_passphrase_frequency(freq);
        keychain_set_passphrase_type(type);
        keychain_persist_key_flags();
    }
}

// NOTE: Only boards listed here have brightness controls
#if defined(CONFIG_BOARD_TYPE_JADE_V1_1) || defined(CONFIG_BOARD_TYPE_JADE_V2_ANY)                                     \
    || defined(CONFIG_BOARD_TYPE_WS_TOUCH_LCD2) || defined(CONFIG_BOARD_TYPE_WS_TOUCH_LCD35)                           \
    || defined(CONFIG_BOARD_TYPE_TTGO_TDISPLAY) || defined(CONFIG_BOARD_TYPE_M5_STICKC_PLUS_2)
static void handle_screen_brightness(void)
{
    static const char* LABELS[] = { "Min(1)", "Low(2)", "Medium(3)", "High(4)", "Max(5)" };

    const uint8_t initial_brightness = storage_get_brightness();
    uint8_t new_brightness = initial_brightness;
    if (new_brightness < BACKLIGHT_MIN) {
        new_brightness = BACKLIGHT_MIN;
    }
    if (new_brightness > BACKLIGHT_MAX) {
        new_brightness = BACKLIGHT_MAX;
    }

    gui_view_node_t* item_text = NULL;
    gui_activity_t* const act = make_carousel_activity("Brightness", NULL, &item_text);
    JADE_ASSERT(item_text);
    gui_update_text(item_text, LABELS[new_brightness - 1]);
    gui_set_current_activity(act);

    int32_t ev_id;
    bool done = false;
    while (!done) {
        // wait for a GUI event
        gui_activity_wait_event(act, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);

#if defined(CONFIG_BOARD_TYPE_TTGO_TDISPLAY)
        // Match TTGO value-selection direction to the rest of its numeric entry UI.
        if (ev_id == GUI_WHEEL_LEFT_EVENT) {
            ev_id = GUI_WHEEL_RIGHT_EVENT;
        } else if (ev_id == GUI_WHEEL_RIGHT_EVENT) {
            ev_id = GUI_WHEEL_LEFT_EVENT;
        }
#endif

        switch (ev_id) {
        case GUI_WHEEL_LEFT_EVENT:
            if (new_brightness > BACKLIGHT_MIN) {
                power_backlight_on(--new_brightness);
                gui_update_text(item_text, LABELS[new_brightness - 1]);
            }
            break;

        case GUI_WHEEL_RIGHT_EVENT:
            if (new_brightness < BACKLIGHT_MAX) {
                power_backlight_on(++new_brightness);
                gui_update_text(item_text, LABELS[new_brightness - 1]);
            }
            break;

        default:
            done = (ev_id == gui_get_click_event());
        }
    }

    // Persist updated preferences
    if (new_brightness != initial_brightness) {
        storage_set_brightness(new_brightness);
    }
}
#endif

static void update_idle_timeout_text(gui_view_node_t* timeout_text, const uint16_t timeout)
{
    JADE_ASSERT(timeout_text);
    char txt[16];

    // Prefer to display in minutes
    if (timeout == UINT16_MAX) {
        const int ret = snprintf(txt, sizeof(txt), "Disabled");
        JADE_ASSERT(ret > 0 && ret < sizeof(txt));
    } else if (timeout == 60) {
        const int ret = snprintf(txt, sizeof(txt), "1 minute");
        JADE_ASSERT(ret > 0 && ret < sizeof(txt));
    } else if (timeout % 60 == 0) {
        const int ret = snprintf(txt, sizeof(txt), "%u minutes", timeout / 60);
        JADE_ASSERT(ret > 0 && ret < sizeof(txt));
    } else {
        const int ret = snprintf(txt, sizeof(txt), "%u seconds", timeout);
        JADE_ASSERT(ret > 0 && ret < sizeof(txt));
    }
    gui_update_text(timeout_text, txt);
}

static void handle_idle_timeout(void)
{
    static const uint16_t VALUES[] = {
        60, 120, 180, 300, 600, 900, 1200, 1800, 3600, UINT16_MAX // UINT16_MAX == OFF
    };
    static const uint16_t num_values = sizeof(VALUES) / sizeof(VALUES[0]);

    // Get/track the idle timeout
    const uint16_t initial_timeout = storage_get_idle_timeout();
    uint16_t new_timeout = initial_timeout;

    // Find the position in the list of allowed values
    // (NOTE: UINT16_MAX as final value prevents off-the-end)
    uint8_t pos = 0;
    while (VALUES[pos] < new_timeout) {
        ++pos;
    }

    gui_view_node_t* item_text = NULL;
    gui_activity_t* const act = make_carousel_activity("Idle Timeout", NULL, &item_text);
    JADE_ASSERT(item_text);
    update_idle_timeout_text(item_text, new_timeout);
    gui_set_current_activity(act);

    int32_t ev_id;
    bool done = false;
    while (!done) {
        // wait for a GUI event
        gui_activity_wait_event(act, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);

        switch (ev_id) {
        case GUI_WHEEL_LEFT_EVENT:
            pos = (pos + num_values - 1) % num_values;
            new_timeout = VALUES[pos];
            update_idle_timeout_text(item_text, new_timeout);
            break;

        case GUI_WHEEL_RIGHT_EVENT:
            pos = (pos + 1) % num_values;
            new_timeout = VALUES[pos];
            update_idle_timeout_text(item_text, new_timeout);
            break;

        default:
            done = (ev_id == gui_get_click_event());
        }
    }

    // Persist updated preferences
    if (new_timeout != initial_timeout) {
        storage_set_idle_timeout(new_timeout);
    }
}

static void update_home_screen_item_highlight_color(gui_view_node_t* item)
{
    JADE_ASSERT(item);
    JADE_ASSERT(item->parent);
    JADE_ASSERT(item->parent->kind == FILL);
    gui_set_color(item->parent, gui_get_highlight_color());
}

static void handle_display_theme(void)
{
    static const char* THEME_NAMES[GUI_NUM_DISPLAY_THEMES]
        = { "Jade Green", "Bitcoin Orange", "Liquid Blue", "Cypherpunk Black", "Open-Source Opal" };
    JADE_ASSERT(GUI_NUM_DISPLAY_THEMES < GUI_FLAGS_THEMES_MASK);

    const uint8_t initial_gui_flags = storage_get_gui_flags();
    const uint8_t initial_theme = initial_gui_flags & GUI_FLAGS_THEMES_MASK;

    uint8_t new_theme = initial_theme < GUI_NUM_DISPLAY_THEMES ? initial_theme : 0;

    gui_view_node_t* item_text = NULL;
    gui_activity_t* const act = make_carousel_activity("Theme", NULL, &item_text);
    JADE_ASSERT(item_text);
    gui_update_text(item_text, THEME_NAMES[new_theme]);
    gui_set_current_activity(act);

    int32_t ev_id;
    bool done = false;
    while (!done) {
        // wait for a GUI event
        gui_activity_wait_event(act, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);

        switch (ev_id) {
        case GUI_WHEEL_LEFT_EVENT:
            new_theme = (new_theme + GUI_NUM_DISPLAY_THEMES - 1) % GUI_NUM_DISPLAY_THEMES;
            gui_set_highlight_color(new_theme);
            update_carousel_highlight_color(item_text, gui_get_highlight_color(), true);
            gui_update_text(item_text, THEME_NAMES[new_theme]);
            break;

        case GUI_WHEEL_RIGHT_EVENT:
            new_theme = (new_theme + 1) % GUI_NUM_DISPLAY_THEMES;
            gui_set_highlight_color(new_theme);
            update_carousel_highlight_color(item_text, gui_get_highlight_color(), true);
            gui_update_text(item_text, THEME_NAMES[new_theme]);
            break;

        default:
            done = (ev_id == gui_get_click_event());
        }
    }

    // Persist updated preferences
    if (new_theme != initial_theme) {
        JADE_ASSERT(new_theme < GUI_FLAGS_THEMES_MASK);
        const uint8_t new_gui_flags
            = (new_theme & GUI_FLAGS_THEMES_MASK) | (initial_gui_flags & ~GUI_FLAGS_THEMES_MASK);
        storage_set_gui_flags(new_gui_flags);

        // Also update top-level (long-lived) home screen with new colors
        update_home_screen_item_highlight_color(home_screen_selected_entry.symbol);
        update_home_screen_item_highlight_color(home_screen_selected_entry.text);
    }
}

static void handle_flip_orientation(void)
{
    const uint8_t initial_gui_flags = storage_get_gui_flags();
    const bool initial_flipped_orientation = initial_gui_flags & GUI_FLAGS_FLIP_ORIENTATION;
    const bool new_flipped_orientation = gui_set_flipped_orientation(!initial_flipped_orientation); // toggle

    if (new_flipped_orientation != initial_flipped_orientation) {
        const uint8_t new_gui_flags = new_flipped_orientation ? initial_gui_flags | GUI_FLAGS_FLIP_ORIENTATION
                                                              : initial_gui_flags & ~GUI_FLAGS_FLIP_ORIENTATION;
        storage_set_gui_flags(new_gui_flags);
    }

    // Repaint the screen (as now inverted/rotated)
    const gui_activity_t* const act = gui_current_activity();
    if (act) {
        gui_repaint(act->root_node);
    }
}

// Device info
static void handle_storage(void)
{
    size_t entries_used, entries_free;
    if (!storage_get_stats(&entries_used, &entries_free)) {
        await_error("Error accessing storage!");
        return;
    }

    gui_activity_t* const act = make_storage_stats_activity(entries_used, entries_free);
    gui_set_current_activity(act);
    while (
        !gui_activity_wait_event(act, GUI_BUTTON_EVENT, BTN_SETTINGS_DEVICE_INFO_STORAGE_EXIT, NULL, NULL, NULL, 0)) {
        // await button press
    }
}

static void handle_info_detail_screen(const char* title, const char* detail)
{
    JADE_ASSERT(title);
    JADE_ASSERT(detail);

    gui_activity_t* const act = make_show_single_value_activity(title, detail);
    gui_set_current_activity(act);
    while (!gui_activity_wait_event(act, GUI_BUTTON_EVENT, BTN_BACK, NULL, NULL, NULL, 0)) {
        // await button press
    }
}

static void handle_display_fwversion(void) { handle_info_detail_screen("Firmware Version", running_app_info.version); }

#ifdef CONFIG_HAS_BATTERY
static void handle_display_battery_volts(void)
{
    char power_status[32] = "NO BAT";
#ifdef CONFIG_HAS_AXP
    const int ret = snprintf(power_status, sizeof(power_status), "%umv", power_get_vbat());
    JADE_ASSERT(ret > 0 && ret < sizeof(power_status));
#elif defined(CONFIG_BOARD_TYPE_M5_STICKC_PLUS_2)
    const uint16_t vbat = power_get_vbat();
    if (vbat > 0) {
        const int ret = snprintf(power_status, sizeof(power_status), "%umv", vbat);
        JADE_ASSERT(ret > 0 && ret < sizeof(power_status));
    }
#elif defined(CONFIG_BOARD_TYPE_WS_TOUCH_LCD2)
    const uint16_t vbat = power_get_vbat() * 3; // applying voltage divider
    if (vbat > 0) {
        const int ret = snprintf(power_status, sizeof(power_status), "%umv", vbat);
        JADE_ASSERT(ret > 0 && ret < sizeof(power_status));
    }
#elif defined(CONFIG_BOARD_TYPE_WS_TOUCH_LCD35)
    const uint16_t vbat = power_get_vbat(); // pmu adc value already in mv
    if (vbat > 0) {
        const int ret = snprintf(power_status, sizeof(power_status), "%umv", vbat);
        JADE_ASSERT(ret > 0 && ret < sizeof(power_status));
    }
#elif defined(CONFIG_HAS_IP5306)
    const float approx_voltage = power_get_vbat() / 1000.0;
    const int ret = snprintf(power_status, sizeof(power_status), "Approx %.1fv", approx_voltage);
    JADE_ASSERT(ret > 0 && ret < sizeof(power_status));
#endif

    handle_info_detail_screen("Battery Volts", power_status);
}
#endif // CONFIG_HAS_BATTERY

// Create the appropriate 'Settings' menu
static gui_activity_t* create_settings_menu(const bool startup_menu)
{
    gui_activity_t* act = NULL;
    if (startup_menu) {
        // Startup (click on splash screen) menu
        act = make_startup_options_activity();
    } else if (keychain_get()) {
        // Unlocked Jade - main settings
        act = make_unlocked_settings_activity(keychain_has_old());
    } else if (keychain_has_pin()) {
        // Locked Jade - before pin entry when saved wallet exists
        act = make_locked_settings_activity();
    } else {
        // Uninitialised Jade - no wallet set
        act = make_uninitialised_settings_activity();
    }
    return act;
}

static void handle_settings(const bool startup_menu)
{
    // Create the appropriate 'Settings' menu
    gui_activity_t* act = create_settings_menu(startup_menu);

    // hw initialised but not unlocked/no wallet loaded
    const bool hw_locked_initialised = !keychain_get() && keychain_has_pin();

    // hw uninitialised and not unlocked/no wallet loaded (ie. no temporary signer)
    const bool hw_locked_uninitialised = !keychain_get() && !keychain_has_pin();

    // NOTE: menu navigation frees prior screens, as the navigation is
    // potentially unbound with all the back and forward buttons.
    bool done = false;
    while (!done) {
        gui_set_current_activity_ex(act, true);

        int32_t ev_id;
        gui_activity_wait_event(act, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);

        switch (ev_id) {

        case BTN_SETTINGS_EXIT:
            done = true;
            break;

        case BTN_SETTINGS_DEVICE_EXIT:
            // Change to base 'Settings' menu
            act = create_settings_menu(startup_menu);
            break;

        case BTN_SETTINGS_DEVICE:
        case BTN_SETTINGS_INFO_EXIT:
            // Change to 'Device' menu
            act = make_device_settings_activity();
            break;

        case BTN_SETTINGS_PREFS_EXIT:
            // Change to 'Device' menu (or 'uninitialised options' menu)
            act = hw_locked_uninitialised ? make_uninitialised_settings_activity() : make_device_settings_activity();
            break;

        case BTN_SETTINGS_INFO:
        case BTN_SETTINGS_DEVICE_INFO_EXIT:
            // Change to 'Info' menu
            act = make_info_activity(running_app_info.version);
            break;

        case BTN_SETTINGS_DEVICE_INFO:
            // Change to 'Device' menu
            act = make_device_info_activity();
            break;

        case BTN_SETTINGS_PREFS:
        case BTN_SETTINGS_DISPLAY_EXIT:
            // Change to 'Preferences' menu (Settings)
            act = make_prefs_settings_activity(hw_locked_initialised);
            break;

        case BTN_SETTINGS_DISPLAY:
            // Change to 'Device' menu
            act = make_display_settings_activity();
            break;

        // Screen handling
        case BTN_SETTINGS_INFO_FWVERSION:
            handle_display_fwversion();
            break;

#ifdef CONFIG_HAS_BATTERY
        case BTN_SETTINGS_DEVICE_INFO_BATTERY:
            handle_display_battery_volts();
            break;
#endif

        case BTN_SETTINGS_DEVICE_INFO_STORAGE:
            handle_storage();
            break;

        case BTN_SETTINGS_IDLE_TIMEOUT:
            handle_idle_timeout();
            break;

        case BTN_SETTINGS_CHANGE_PIN:
            handle_change_pin();
            break;

// NOTE: Only boards listed here have brightness controls
#if defined(CONFIG_BOARD_TYPE_JADE_V1_1) || defined(CONFIG_BOARD_TYPE_JADE_V2_ANY)                                     \
    || defined(CONFIG_BOARD_TYPE_WS_TOUCH_LCD2) || defined(CONFIG_BOARD_TYPE_WS_TOUCH_LCD35)                           \
    || defined(CONFIG_BOARD_TYPE_TTGO_TDISPLAY) || defined(CONFIG_BOARD_TYPE_M5_STICKC_PLUS_2)
        case BTN_SETTINGS_DISPLAY_BRIGHTNESS:
            handle_screen_brightness();
            break;
#endif

        case BTN_SETTINGS_DISPLAY_ORIENTATION:
            handle_flip_orientation();
            break;

        case BTN_SETTINGS_DISPLAY_THEME:
            handle_display_theme();
            // remake parent screen to update colours
            act = make_display_settings_activity();
            break;

        case BTN_SETTINGS_BIP39_PASSPHRASE:
            // persist settings in storage
            handle_passphrase_prefs();
            break;

        case BTN_SETTINGS_WALLET_ERASE_PIN:
            handle_wallet_erase_pin();
            break;

        case BTN_SETTINGS_REPLACE_SEED:
            keyset_replace_seed();
            // The menu is made afresh: it shows "Remove old seed" now
            act = create_settings_menu(false);
            break;

        case BTN_SETTINGS_REMOVE_OLD_SEED:
            keyset_remove_old_seed();
            act = create_settings_menu(false);
            break;

        case BTN_SETTINGS_RESET:
            offer_jade_reset();
            break;

        case BTN_SETTINGS_TEMPORARY_WALLET_LOGIN:
            // If the user starts the process of creating a temporary wallet, we must break out here and not
            // go back to the menu, as a) the 'auth_user' message probably needs to be handled asap, and b) the
            // setup process may have invalidated the menu screens/activities we are using in this loop.
            // ofc if the user declines starting the process, staying in the loop is fine/correct.
            done = offer_temporary_wallet_login();
            break;

        default:
            // Unexpected event, just ignore
            break;
        }
    }
}

void offer_startup_options(void)
{
    const bool is_startup_menu = true;
    handle_settings(is_startup_menu);
}

// Session logout or sleep/power-off
static void handle_session(void)
{
    gui_activity_t* const act = make_session_activity();
    int32_t ev_id;

    while (true) {
        gui_set_current_activity(act);
        if (gui_activity_wait_event(act, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0)) {
            switch (ev_id) {
            case BTN_SESSION_LOGOUT:
                // Logout of current wallet, delete keychain
                keychain_clear();
                return;

            case BTN_SESSION_SLEEP:
                // Shutdown Jade
                power_shutdown();
                return;

            case BTN_SESSION_EXIT:
                return;

            default:
                break;
            }
        }
    }
}

// Process buttons on the dashboard screen
static void handle_btn(const int32_t btn)
{
    switch (btn) {
    case BTN_INITIALIZE:
        initialise_wallet(false);
        break;

    case BTN_SESSION:
        handle_session();
        break;

    case BTN_SETTINGS:
        handle_settings(false);
        break;

#ifdef CONFIG_HAS_CAMERA
    case BTN_AIRGAP:
        // Runs as a task of its own, which owns the screen until the user leaves
        airgap_start();
        break;
#endif

    // The 'connect' screen
    case BTN_CONNECT:
        show_connect_screen = true;
        break;

    case BTN_CONNECT_BACK:
        show_connect_screen = false;
        break;

    default:
        break;
    }
}

// Display the passed dashboard screen
static void display_screen(jade_process_t* process, gui_activity_t* act)
{
    JADE_ASSERT(process);
    JADE_ASSERT(act);

    // Print the main stack usage (high water mark), and the DRAM usage
    JADE_LOGI("Main task stack HWM: %u free", uxTaskGetStackHighWaterMark(NULL));
    JADE_LOGI("DRAM block / free: %u / %u", heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT | MALLOC_CAP_INTERNAL),
        heap_caps_get_free_size(MALLOC_CAP_DEFAULT | MALLOC_CAP_INTERNAL));

    // Switch to passed screen, and at that point free all other managed activities
    // Should be no-op if we didn't switch away from this screen
    gui_set_current_activity_ex(act, true);

#ifdef CONFIG_HEAP_TRACING
    // Stop the trace started when the dashboard was last shown, then dump the
    // internal DRAM heap layout and report allocations which were not freed
    heap_trace_stop();
    heap_caps_dump(MALLOC_CAP_DEFAULT | MALLOC_CAP_INTERNAL);
    dump_mem_report();
    heap_trace_start(HEAP_TRACE_ALL);
#endif

    // Refeed sensor entropy every time we return to dashboard screen
    const TickType_t tick_count = xTaskGetTickCount();
    refeed_entropy(&tick_count, sizeof(tick_count));
}

// Display the dashboard ready or welcome screen.  Await messages or user GUI input.
static void do_dashboard(jade_process_t* process, const keychain_t* const initial_keychain, const bool initial_has_pin,
    gui_activity_t* act_dashboard, wait_event_data_t* event_data)
{
    JADE_ASSERT(process);
    JADE_ASSERT(act_dashboard);
    JADE_ASSERT(event_data);

    // Loop all the time the keychain is unchanged, awaiting either a message
    // from companion app or a GUI interaction from the user
    bool acted = true;
    const uint8_t initial_userdata = keychain_get_userdata();
    const jade_msg_source_t initial_connection_selection = initialisation_source;
    const bool initial_show_connect_screen = show_connect_screen;

    while (keychain_get() == initial_keychain && keychain_has_pin() == initial_has_pin
        && keychain_get_userdata() == initial_userdata && initial_show_connect_screen == show_connect_screen
        && initialisation_source == initial_connection_selection) {
        // If the last loop did something, ensure the current dashboard screen
        // is displayed. (Doing this too eagerly can either cause unnecessary
        // screen flicker or can cause the dashboard to overwrite other screens.)
        // (While the air-gap loop is running it owns the screen)
        if (acted) {
#ifdef CONFIG_HAS_CAMERA
            if (!airgap_session_active())
#endif
                display_screen(process, act_dashboard);
        }

        // Fresh iteration
        acted = false;

        // 1. Process any message if available (do not block if no message available)
        jade_process_load_in_message(process, false);
        if (process->ctx.cbor) {
            main_thread_action = MAIN_THREAD_ACTIVITY_MESSAGE;
#ifdef CONFIG_HAS_CAMERA
            const bool from_qr = process->ctx.source == SOURCE_QR;
#endif
            dispatch_message(process);
#ifdef CONFIG_HAS_CAMERA
            if (from_qr) {
                airgap_message_done();
            }
#endif
            acted = true;
        }

        // 2. Process any outstanding GUI event if we didn't process a message (again, don't block)
        const char* ev_base;
        int32_t ev_id;
        if (!acted) {
            if (sync_wait_event(event_data, &ev_base, &ev_id, NULL, 100 / portTICK_PERIOD_MS) == ESP_OK) {
                if (show_connect_screen && ev_base == GUI_BUTTON_EVENT) {
                    // Normal button press from some other home-like screen
                    // (eg. connect/connect-to screens etc)
                    main_thread_action = MAIN_THREAD_ACTIVITY_UI_MENU;
                    handle_btn(ev_id);
                    acted = true;
                } else if (ev_base == GUI_EVENT) {
                    // Low-level gui event from the generic home screen
                    const size_t nbtns = sizeof(home_menu_items[0]) / sizeof(home_menu_items[0][0]);
                    const home_menu_item_t* menu_item = NULL;
                    if (ev_id == GUI_WHEEL_LEFT_EVENT) {
                        // Back, but skip over any unused menu-item entries (null text)
                        do {
                            home_screen_menu_item = (home_screen_menu_item + nbtns - 1) % nbtns;
                            menu_item = get_selected_home_screen_menu_item(NULL);
                        } while (!menu_item->text);
                        update_home_screen_menu();
                    } else if (ev_id == GUI_WHEEL_RIGHT_EVENT) {
                        // Next, but skip over any unused menu-item entries (null text)
                        do {
                            home_screen_menu_item = (home_screen_menu_item + 1) % nbtns;
                            menu_item = get_selected_home_screen_menu_item(NULL);
                        } while (!menu_item->text);
                        update_home_screen_menu();
                    } else if (ev_id == gui_get_click_event()) {
                        // Click - handle the current button's event
                        main_thread_action = MAIN_THREAD_ACTIVITY_UI_MENU;
                        menu_item = get_selected_home_screen_menu_item(NULL);
                        handle_btn(menu_item->btn_id);
                        acted = true;
                    }
                }
            }
        }

        if (acted) {
            // Cleanup anything attached to the dashboard process
            cleanup_jade_process(process);

            // Assert all sensitive memory was zero'd
            sensitive_assert_empty();

            // Set activity flag back to idle
            main_thread_action = MAIN_THREAD_ACTIVITY_NONE;
        }

        // Ensure to clear any decrypted keychain if in-use ble- or usb- connection lost.
        // Allow serial to be plugged even if we're not unlocked over serial for eg. charging.
        // NOTE: if this clears a populated keychain then this loop will complete
        // and cause this function to return.
        // NOTE: only applies to a *persisted* keychain - ie if we have a pin set, and *NOT*
        // if this is a temporary/emergency-restore wallet.
        if (initial_has_pin && initial_keychain && !keychain_has_temporary()) {
            if ((initial_userdata == SOURCE_SERIAL && !usb_is_powered())
                || (initial_userdata == SOURCE_BLE && !ble_connected())
#ifdef CONFIG_HAS_CAMERA
                || (initial_userdata == SOURCE_QR && !airgap_session_active())
#endif
            ) {
                JADE_LOGI("Connection lost - clearing keychain");
                keychain_clear();
            }
        }
    }
}

#define UPDATE_HOME_SCREEN(screen_type)                                                                                \
    do {                                                                                                               \
        home_screen_type = screen_type;                                                                                \
        home_screen_menu_item = 0;                                                                                     \
        update_home_screen(status_light, status_text, label);                                                          \
        update_home_screen_menu();                                                                                     \
    } while (false)

// Main/default screen/process when ready for user interaction
void dashboard_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());

    jade_process_t* process = process_ptr;
    ASSERT_NO_CURRENT_MESSAGE(process);

    // At startup we expect no keychain
    JADE_ASSERT(!keychain_get());

    // Populate the static fields about the unit/fw
    device_name = get_jade_id();
    JADE_ASSERT(device_name);

    // Migrate to an empty activity, to free the splash screen
    gui_set_current_activity_ex(gui_make_activity(), true);

    // NOTE: Create 'Ready' screen for when Jade is unlocked and ready to use early, so that
    // it does not fragment the RAM (since it is long-lived).
    // NOTE: The main home screen is created as an 'unmanaged' activity, so it is not placed
    // in the list of activities to be freed by 'set_current_activity_ex()' calls.
    // This is desirable as this screen is never freed and lives as long as the application.

    // NOTE: the menu nodes are static, so we can update the menu displayed when the user scrolls
    gui_view_node_t* status_light = NULL;
    gui_view_node_t* status_text = NULL;
    gui_view_node_t* label = NULL;
    gui_activity_t* const act_home = make_home_screen_activity(device_name, running_app_info.version,
        &home_screen_selected_entry, &home_screen_next_entry, &status_light, &status_text, &label);
    JADE_ASSERT(home_screen_selected_entry.symbol);
    JADE_ASSERT(home_screen_selected_entry.text);
    JADE_ASSERT(home_screen_next_entry.symbol);
    JADE_ASSERT(home_screen_next_entry.text);
    JADE_ASSERT(status_light);
    JADE_ASSERT(status_text);
    JADE_ASSERT(label);

    // We may as well associate the long-lived event data with this activity also
    wait_event_data_t* const event_data = gui_activity_make_wait_event_data(act_home);
    JADE_ASSERT(event_data);

    // Register for all events on the home screen
    gui_activity_register_event(act_home, GUI_EVENT, ESP_EVENT_ANY_ID, sync_wait_event_handler, event_data);

    while (true) {
        // Create/set current 'dashboard' screen, then process all events until that
        // dashboard is no longer appropriate - ie. until the keychain is set (or unset).
        // We have five cases:
        // 1. Ready - has keys already associated with a message source
        //    - ready screen  (created early and persistent, see above)
        // 2. Unused keys - has keys in memory, but not yet connected to an app
        //    - connect-to screen
        // 3. Locked - has persisted/encrypted keys, but no keys in memory
        //    - welcome-back screen
        // 4. Connect - as above, but user has clicked into the explanatory 'connect' screen
        //    - connect screen
        // 5. Uninitialised - has no persisted/encrypted keys and no keys in memory
        //    - setup screen
        gui_activity_t* act_dashboard = NULL;
        const bool has_pin = keychain_has_pin();
        const keychain_t* initial_keychain = keychain_get();

        if (show_connect_screen) {
            // Some sort of connection is in progress
            if (initial_keychain) {
                JADE_LOGI("Wallet/keys initialised but not yet saved/authed - showing Connect-To screen");
                act_dashboard = make_connect_to_activity(device_name);
                gui_activity_register_event(
                    act_dashboard, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, sync_wait_event_handler, event_data);
            } else {
                JADE_LOGI("User navigated to 'connect' screen");
                act_dashboard = make_connect_activity();
                gui_activity_register_event(
                    act_dashboard, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, sync_wait_event_handler, event_data);
            }
        } else {
            // Show home screen
            initialisation_source = SOURCE_NONE; // Not mid-initialisation
            if (initial_keychain) {
                JADE_ASSERT(keychain_get_userdata() != SOURCE_NONE);
                JADE_LOGI("Connected and have wallet/keys - showing home screen/Active");
                UPDATE_HOME_SCREEN(HOME_SCREEN_TYPE_ACTIVE);
            } else if (has_pin) {
                JADE_LOGI("Wallet/keys pin set but not yet loaded - showing home screen/Initialised");
                UPDATE_HOME_SCREEN(HOME_SCREEN_TYPE_LOCKED);
            } else {
                JADE_LOGI("No wallet/keys and no pin set - showing home screen/Uninitialised");
                UPDATE_HOME_SCREEN(HOME_SCREEN_TYPE_UNINIT);
            }
            act_dashboard = act_home;
        }

        // This call loops/blocks all the time the user keychain (and related details)
        // remains unchanged.  When it changes we go back round this loop setting
        // a new 'dashboard' screen and re-running the dashboard processing loop.
        // NOTE: disconnecting serial will cause any keys to
        // be cleared (and bzero'd).
        do_dashboard(process, initial_keychain, has_pin, act_dashboard, event_data);
    }
}
#endif // AMALGAMATED_BUILD
