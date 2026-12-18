#ifndef AMALGAMATED_BUILD
#include "../button_events.h"
#include "../jade_assert.h"
#include "../keychain.h"
#include "../power.h"
#include "../process.h"
#include "../sensitive.h"
#include "../storage.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../utils/network.h"

#include <sodium/utils.h>
#include <stdio.h>
#include <strings.h>

#include "holder.h"
#include "process_utils.h"

// Wallet initialisation functions
void initialise_with_mnemonic(bool temporary_restore);
void get_passphrase(char* passphrase, size_t passphrase_len);
bool keyset_ask_passphrases(void);

// Whether we want to change the PIN on the next unlock
static bool change_pin_requested = false;

#ifdef CONFIG_DEBUG_UNATTENDED_CI
typedef struct {
    uint32_t pin;
    uint32_t new_pin;
    bool has_new_pin;
} debug_pin_ctx_t;
static debug_pin_ctx_t debug_pin_ctx = { .pin = DEBUG_CI_DEFAULT_PIN };
#endif

void set_request_change_pin(const bool change_pin)
{
    change_pin_requested = change_pin;
#ifdef CONFIG_DEBUG_UNATTENDED_CI
    if (!change_pin) {
        debug_pin_ctx.has_new_pin = false;
    }
#endif
}

#ifdef CONFIG_DEBUG_MODE
#ifdef CONFIG_DEBUG_UNATTENDED_CI
static void debug_copy_pin(const uint32_t pin, digit_entry_t* digit_entry_out)
{
    char digits[sizeof(digit_entry_out->digit) + 1]; // Nul terminated
    const int ret = snprintf(digits, sizeof(digits), "%06" PRIu32, pin);
    JADE_ASSERT(ret == sizeof(digits) - 1);
    memcpy(digit_entry_out->digit, digits, ret);
}

void debug_set_pin(const uint32_t pin)
{
    JADE_ASSERT(pin <= DIGIT_ENTRY_UINT_MAX);
    debug_pin_ctx.pin = pin;
    set_request_change_pin(false);
}

void debug_set_pin_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "debug_set_pin");
    GET_MSG_PARAMS(process);

    debug_pin_ctx_t ctx;
    if (!rpc_get_uint32("pin", &params, &ctx.pin) || ctx.pin > DIGIT_ENTRY_UINT_MAX) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid pin");
        goto cleanup;
    }

    ctx.has_new_pin = rpc_get_uint32("new_pin", &params, &ctx.new_pin);
    if (ctx.has_new_pin && ctx.new_pin > DIGIT_ENTRY_UINT_MAX) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid new_pin");
        goto cleanup;
    }

    debug_pin_ctx = ctx;
    set_request_change_pin(ctx.has_new_pin);
    jade_process_reply_to_message_ok(process);
cleanup:
    return;
}
#endif // CONFIG_DEBUG_UNATTENDED_CI
#endif // CONFIG_DEBUG_MODE

static void check_wallet_erase_pin(jade_process_t* process, const uint8_t* pin_entered, const size_t pin_len)
{
    JADE_ASSERT(pin_entered);

    uint8_t pin_erase[DIGIT_ENTRY_SIZE];
    if (pin_len == sizeof(pin_erase) && storage_get_wallet_erase_pin(pin_erase, sizeof(pin_erase))
        && !sodium_memcmp(pin_erase, pin_entered, pin_len)) {
        // 'Wallet erase' PIN entered.  Erase wallet keys and reset passphrase setting
        keychain_erase_encrypted();
        keychain_set_passphrase_frequency(PASSPHRASE_NEVER);
        keychain_persist_key_flags();

        // Show/return 'Internal Error' message, and shut-down
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Internal Error");

        await_error("Internal Error!");
        power_shutdown();
    }
}

// Build a PIN-screen title naming the requesting interface, eg. "Unlock (USB)"
static void make_pin_title(const jade_msg_source_t source, const char* base_title, char* title, const size_t title_len)
{
    JADE_ASSERT(base_title);
    JADE_ASSERT(title && title_len);

    const char* const source_name = source == SOURCE_NONE ? NULL : get_interface_ui_name(source);
    const int ret = source_name ? snprintf(title, title_len, "%s (%s)", base_title, source_name)
                                : snprintf(title, title_len, "%s", base_title);
    JADE_ASSERT(ret > 0 && (size_t)ret < title_len);
}

// Have the user enter the PIN on the device, with the attempts left if few
static bool enter_pin(jade_process_t* process, const char* title, uint8_t* pin, const size_t pin_len)
{
    JADE_ASSERT(process && title);
    JADE_ASSERT(pin && pin_len == DIGIT_ENTRY_SIZE);

    const uint8_t pin_attempts_remaining = keychain_pin_attempts_remaining();
    JADE_LOGD("pin attempts remaining: %u", pin_attempts_remaining);

    const char* msg = NULL;
    switch (pin_attempts_remaining) {
    case 2:
        msg = "Two attempts remaining";
        break;
    case 1:
        msg = "Final attempt";
        break;
    default:
        msg = NULL;
    }

    digit_entry_t digit_entry = { .entry_type = DIGIT_ENTRY_PIN, .initial_state = RANDOM, .digits_shown = false };
    JADE_ASSERT(sizeof(digit_entry.digit) == pin_len);
    make_digit_entry_activity(&digit_entry, title, msg);
    JADE_ASSERT(digit_entry.activity);
    SENSITIVE_PUSH(&digit_entry, sizeof(digit_entry_t));

    gui_set_current_activity(digit_entry.activity);

#ifndef CONFIG_DEBUG_UNATTENDED_CI
    if (!run_digit_entry_loop(&digit_entry)) {
        // User abandoned entering pin
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User abandoned pin entry");
        SENSITIVE_POP(&digit_entry);
        return false;
    }
#else
    // Debug unattended ci build: use hardcoded pin after a short delay
    vTaskDelay(CONFIG_DEBUG_UNATTENDED_CI_TIMEOUT_MS / portTICK_PERIOD_MS);
    debug_copy_pin(debug_pin_ctx.pin, &digit_entry);
#endif
    memcpy(pin, digit_entry.digit, sizeof(digit_entry.digit));
    SENSITIVE_POP(&digit_entry);
    return true;
}

static bool get_pin_get_holder(jade_process_t* process, const char* title, uint8_t* pin, const size_t pin_len,
    holder_unlock_t* holder)
{
    JADE_ASSERT(process && title);
    JADE_ASSERT(pin && pin_len == DIGIT_ENTRY_SIZE);
    JADE_ASSERT(holder);

    // At this point we should have encrypted keys persisted in the flash
    JADE_ASSERT(keychain_has_pin());
    JADE_ASSERT(keychain_pin_attempts_remaining() > 0); // Shouldn't be here otherwise

    if (!enter_pin(process, title, pin, pin_len)) {
        return false;
    }

    const char* message[] = { "Checking..." };
    display_message_activity(message, 1);

    // Ask the host for a holder's secret and combine it with the PIN
    // NOTE: if the holder is missing or wrong, the reply message will be sent
    // (and no PIN attempt is used: the keychain has not been touched)
    return holder_get(process, pin, pin_len, holder);
}

static bool set_pin_get_pin(jade_process_t* process, const char* title, uint8_t* pin, const size_t pin_len)
{
    JADE_ASSERT(process && title);
    JADE_ASSERT(pin && pin_len == DIGIT_ENTRY_SIZE);

    // Enter PIN to lock mnemonic/key material.
    digit_entry_t digit_entry = { .entry_type = DIGIT_ENTRY_PIN, .initial_state = RANDOM, .digits_shown = false };
    JADE_ASSERT(sizeof(digit_entry.digit) == pin_len);
    make_digit_entry_activity(&digit_entry, title, NULL);
    JADE_ASSERT(digit_entry.activity);
    SENSITIVE_PUSH(&digit_entry, sizeof(digit_entry_t));

    while (true) {
        reset_digit_entry(&digit_entry, title);

        gui_set_current_activity(digit_entry.activity);

#ifndef CONFIG_DEBUG_UNATTENDED_CI
        if (!run_digit_entry_loop(&digit_entry)) {
            // User abandoned setting new pin
            jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User abandoned setting new PIN");
            SENSITIVE_POP(&digit_entry);
            return false;
        }
#else
        // Debug unattended ci build: use hardcoded pin after a short delay
        vTaskDelay(CONFIG_DEBUG_UNATTENDED_CI_TIMEOUT_MS / portTICK_PERIOD_MS);
        debug_copy_pin(debug_pin_ctx.has_new_pin ? debug_pin_ctx.new_pin : debug_pin_ctx.pin, &digit_entry);
#endif

        // this is the first pin, copy it and clear screen fields and have the user confirm
        memcpy(pin, digit_entry.digit, sizeof(digit_entry.digit));
        char confirm_pin_title[40]; // sufficient
        make_pin_title(process->ctx.source, "Confirm PIN", confirm_pin_title, sizeof(confirm_pin_title));
        reset_digit_entry(&digit_entry, confirm_pin_title);

#ifndef CONFIG_DEBUG_UNATTENDED_CI
        if (!run_digit_entry_loop(&digit_entry)) {
            // User abandoned second input - back to first ...
            continue;
        }
#else
        // Debug unattended ci build: copy back the original pin for checking
        vTaskDelay(CONFIG_DEBUG_UNATTENDED_CI_TIMEOUT_MS / portTICK_PERIOD_MS);
        memcpy(digit_entry.digit, pin, sizeof(digit_entry.digit));
#endif

        // check that the two pins are the same
        JADE_LOGD("Checking pins match");
        if (!sodium_memcmp(pin, digit_entry.digit, sizeof(digit_entry.digit))) {
            // Pins match
            JADE_LOGI("New pin confirmed");
            break;
        } else {
            // Pins mismatch - try again
            const char* message[] = { "Pin mismatch,", "please try again." };
            if (!await_continueback_activity(NULL, message, 2, true)) {
                // Abandon setting new pin
                jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User abandoned setting new PIN");
                SENSITIVE_POP(&digit_entry);
                return false;
            }
        }
    }
    SENSITIVE_POP(&digit_entry);
    return true;
}

static bool get_pin_load_keys(jade_process_t* process, const bool suppress_pin_change_confirmation)
{
    JADE_ASSERT(process);

    // At this point we should have encrypted keys persisted in the flash but
    // *NOT* have any keys in-memory.  We need the holder's secret to decrypt.
    JADE_ASSERT(!keychain_get());
    JADE_ASSERT(keychain_has_pin());
    bool rslt = false;

    uint8_t pin[DIGIT_ENTRY_SIZE];
    SENSITIVE_PUSH(pin, sizeof(pin));
    holder_unlock_t holder;
    SENSITIVE_PUSH(&holder, sizeof(holder));

    // Get the PIN and the holder's secret
    const char* unlock_pin_msg = suppress_pin_change_confirmation ? "Enter Current PIN" : "Unlock";
    char unlock_pin_title[40]; // sufficient
    make_pin_title(process->ctx.source, unlock_pin_msg, unlock_pin_title, sizeof(unlock_pin_title));
    if (!get_pin_get_holder(process, unlock_pin_title, pin, sizeof(pin), &holder)) {
        // User abandoned entering PIN, or the holder was missing or refused
        // NOTE: reply message will have already been sent
        goto cleanup;
    }

    // Unwrap the wallet key (a wrong PIN fails here, and costs one of the shared attempts),
    // then load the wallet master key from flash with it
    if (!keychain_unwrap_wallet_key(holder.aeskey, sizeof(holder.aeskey), holder.wrap, sizeof(holder.wrap))) {
        JADE_LOGE("Failed to unwrap wallet key - Incorrect PIN");

        // Handle this being the 'erase' pin
        check_wallet_erase_pin(process, pin, sizeof(pin));

        jade_process_reply_to_message_fail(process);

        await_error("Incorrect PIN!");
        goto cleanup;
    }
    keychain_remember_pin(pin, sizeof(pin));
    if (!keychain_load(keychain_get_wallet_key(), KEYCHAIN_WALLET_KEY_LEN)) {
        JADE_LOGE("Failed to load keys - Incorrect PIN");

        // Handle this being the 'erase' pin
        check_wallet_erase_pin(process, pin, sizeof(pin));

        jade_process_reply_to_message_fail(process);

        await_error("Incorrect PIN!");
        goto cleanup;
    }

    // See if we additionally need a passphrase from the user
    if (keychain_requires_passphrase()) {
        // Loading from storage succeeded, but we still have no wallet keys.
        // May require the input of a user passphrase also.
        char passphrase[PASSPHRASE_MAX_LEN + 1];
        SENSITIVE_PUSH(passphrase, sizeof(passphrase));
        passphrase[0] = '\0';

        // Get any passphrase that may be required
        get_passphrase(passphrase, sizeof(passphrase));

        display_processing_message_activity();

        if (!keychain_complete_derivation_with_passphrase(passphrase)) {
            SENSITIVE_POP(passphrase);
            JADE_LOGE("Failed to derive wallet");
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive wallet");

            await_error("Failed to derive wallet");
            goto cleanup;
        }
        SENSITIVE_POP(passphrase);
    }

    // The seeds of a key set with a passphrase to ask for (the old ones too)
    if (!keyset_ask_passphrases()) {
        JADE_LOGE("Failed to derive a seed of the key set");
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive wallet");
        await_error("Failed to derive wallet");
        goto cleanup;
    }

    // Re-set the (loaded) keychain in order to confirm the 'source'
    // (ie interface) which we will accept receiving messages from.
    // (This also clears any temporarily cached mnemonic entropy data)
    keychain_set(keychain_get(), process->ctx.source, false);
    rslt = true;

    // Optionally change PIN
    if (change_pin_requested) {
        const char* question[] = { "Do you want to", "change your PIN?" };
        if (suppress_pin_change_confirmation || await_yesno_activity("Change PIN", question, 2, true)) {
            // The other holders' secrets are not known here, so they cannot be re-wrapped under
            // the new PIN: only the holder that unlocked this time is kept
            const char* warning[] = { "Other holders will", "be removed" };
            if (holder_count() > 1 && !await_yesno_activity("Change PIN", warning, 2, true)) {
                JADE_LOGW("Abandoned change-PIN");
                await_error("Change-PIN abandoned");
                goto cleanup;
            }
            char new_pin_title[40]; // sufficient
            make_pin_title(process->ctx.source, "Enter New PIN", new_pin_title, sizeof(new_pin_title));
            if (set_pin_get_pin(process, new_pin_title, pin, sizeof(pin))) {
                JADE_LOGI("PIN changed");
                const char* message[] = { "Persisting PIN data..." };
                display_message_activity(message, 1);

                // Re-wrap the wallet key for this holder only, in one write: the keychain stays under K
                uint8_t record[HOLDER_RECORD_LEN];
                if (holder_make_record(holder.id, holder.secret, pin, sizeof(pin), record)
                    && holder_save_only(record)) {
                    keychain_remember_pin(pin, sizeof(pin));
                    await_message("PIN changed");
                } else {
                    JADE_LOGE("Failed to re-encrypt with changed PIN data");
                    await_error("Failed to re-encrypt key data!");
                    goto cleanup;
                }
            } else {
                JADE_LOGW("Abandoned change-PIN");
                await_error("Change-PIN abandoned");
                goto cleanup;
            }
        }
    }

    // All good
    set_request_change_pin(false); // clear flag
    jade_process_reply_to_message_ok(process);
    JADE_LOGI("Success");

cleanup:
    if (!rslt) {
        keychain_clear_wallet_key(); // nothing is unlocked
    }
    SENSITIVE_POP(&holder);
    SENSITIVE_POP(pin);
    return rslt;
}

static bool set_pin_save_keys(jade_process_t* process)
{
    // At this point we should have keys in-memory, but should *NOT* have
    // any encrypted keys persisted in the flash memory - ie. no PIN set.
    JADE_ASSERT(keychain_get());
    JADE_ASSERT(!keychain_has_pin());
    JADE_ASSERT(!keychain_has_temporary());
    bool rslt = false;

    uint8_t pin[DIGIT_ENTRY_SIZE];
    SENSITIVE_PUSH(pin, sizeof(pin));
    uint8_t id[HOLDER_ID_LEN];
    uint8_t secret[HOLDER_SECRET_LEN];
    SENSITIVE_PUSH(secret, sizeof(secret));
    uint8_t record[HOLDER_RECORD_LEN];

#ifdef CONFIG_DEBUG_UNATTENDED_CI
    debug_pin_ctx.has_new_pin = false; // Ignore pending test PIN change during wallet setup
#endif

    // Get the new PIN
    char new_pin_title[40]; // sufficient
    make_pin_title(process->ctx.source, "Enter New PIN", new_pin_title, sizeof(new_pin_title));
    if (!set_pin_get_pin(process, new_pin_title, pin, sizeof(pin))) {
        // User abandoned entering PIN
        // NOTE: reply message will have already been sent
        goto cleanup;
    }

    const char* message[] = { "Persisting PIN data..." };
    display_message_activity(message, 1);

    // Make a new holder secret and have the host store it
    // NOTE: if the host does not confirm, the reply message will be sent
    if (!holder_new(process, id, secret)) {
        goto cleanup;
    }

    // Make the wallet key, and record the holder with it wrapped under the PIN and secret.
    // The record goes first: until the keychain is stored there is no PIN set, and a failure
    // leaves nothing that locks anything.
    keychain_make_wallet_key();
    if (!holder_make_record(id, secret, pin, sizeof(pin), record) || !holder_save_only(record)) {
        JADE_LOGE("Failed to persist holder");
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to persist holder");
        await_error("Failed to persist holder");
        goto cleanup;
    }

    // Persist wallet master key (or mnemonic entropy if passphrase-protected) to flash memory,
    // encrypted under the wallet key
    if (!keychain_store(keychain_get_wallet_key(), KEYCHAIN_WALLET_KEY_LEN)) {
        JADE_LOGE("Failed to store key data encrypted in flash memory!");
        jade_process_reject_message(
            process, CBOR_RPC_INTERNAL_ERROR, "Failed to store key data encrypted in flash memory");

        await_error("Failed to persist key data");
        goto cleanup;
    }
    keychain_remember_pin(pin, sizeof(pin));

    // Re-set the (same) keychain in order to confirm the 'source'
    // (ie interface) which we will accept receiving messages from.
    // (This also clears any temporarily cached mnemonic entropy data)
    keychain_set(keychain_get(), process->ctx.source, false);
    rslt = true;

    // All good
    set_request_change_pin(false); // clear flag
    jade_process_reply_to_message_ok(process);
    JADE_LOGI("Success");

cleanup:
    if (!rslt) {
        keychain_clear_wallet_key();
        storage_erase_holders(); // no PIN is set: nothing for them to unlock
    }
    SENSITIVE_POP(secret);
    SENSITIVE_POP(pin);
    return rslt;
}

// Add a holder (the wallet is unlocked, so the wallet key is in memory): the user confirms,
// and enters the PIN, which is checked against the one that unlocked the wallet, counted as
// an unlock's attempts are.  The new secret is recorded only once the host has stored it.
void authority_add_holder_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "authority_add_holder");

    uint8_t pin[DIGIT_ENTRY_SIZE];
    SENSITIVE_PUSH(pin, sizeof(pin));
    uint8_t id[HOLDER_ID_LEN];
    uint8_t secret[HOLDER_SECRET_LEN];
    SENSITIVE_PUSH(secret, sizeof(secret));
    uint8_t record[HOLDER_RECORD_LEN];

    if (!keychain_get_wallet_key() || keychain_has_temporary()) {
        jade_process_reject_message(process, CBOR_RPC_HW_LOCKED, "Needs a wallet protected by a PIN");
        goto cleanup;
    }
    const size_t n = holder_count();
    if (n == 0 || n >= HOLDERS_MAX) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "No more holders can be added");
        await_error_2("No more holders", "can be added");
        goto cleanup;
    }

    char count_msg[24]; // sufficient
    const int ret = snprintf(count_msg, sizeof(count_msg), "Holder %u of %u", (unsigned)(n + 1), HOLDERS_MAX);
    JADE_ASSERT(ret > 0 && (size_t)ret < sizeof(count_msg));
    const char* question[] = { "Add a holder?", count_msg };
    if (!await_yesno_activity("Add holder", question, 2, true)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined to add a holder");
        goto cleanup;
    }

    char pin_title[40]; // sufficient
    make_pin_title(process->ctx.source, "Enter PIN", pin_title, sizeof(pin_title));
    if (!enter_pin(process, pin_title, pin, sizeof(pin))) {
        goto cleanup;
    }
    if (!keychain_pin_check_counted(pin, sizeof(pin))) {
        // Not the PIN the wallet was unlocked with: nothing changes, and the attempt is counted
        // as an unlock's is (the last one wipes the device)
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Wrong PIN");
        await_error("Incorrect PIN!");
        goto cleanup;
    }

    if (!holder_new(process, id, secret)) {
        goto cleanup; // the host did not confirm: reply already sent, nothing recorded
    }
    if (!holder_make_record(id, secret, pin, sizeof(pin), record) || !holder_append(record)) {
        JADE_LOGE("Failed to persist holder");
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to persist holder");
        await_error("Failed to persist holder");
        goto cleanup;
    }
    jade_process_reply_to_message_ok(process);
    JADE_LOGI("Holder added");

cleanup:
    SENSITIVE_POP(secret);
    SENSITIVE_POP(pin);
    return;
}

void auth_user_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "auth_user");
    GET_MSG_PARAMS(process);

    if (KEYCHAIN_UNLOCKED_BY_OTHER_MESSAGE_SOURCE(process)) {
        // Reject the message as hw unlocked on other source
        const char* errmsg = keychain_has_temporary()
            ? "Cannot process message - temporary wallet associated with different connection"
            : "Cannot process message - wallet associated with different connection";
        jade_process_reject_message(process, CBOR_RPC_HW_LOCKED, errmsg);
        goto cleanup;
    }

    CHECK_NETWORK_CONSISTENT(process);

    // Can optionally include epoch time to set internal clock
    if (rpc_has_field_data("epoch", &params)) {
        const char* errmsg = NULL;
        const int errcode = params_set_epoch_time(&params, &errmsg);
        if (errcode) {
            jade_process_reject_message(process, errcode, errmsg);
            goto cleanup;
        }
    }

    // Optional flag to suppress user confirmation of any pin change
    const bool suppress_pin_change_confirmation = rpc_get_bool_or("suppress_pin_change_confirmation", &params, false);

    // We have five cases:
    // 1. Temporary - has a temporary keys in memory
    //    - nothing to do here, just return ok  (having checked message source)
    // 2. Ready - has persisted/encrypted keys, and these have been decrypted and are ready to use
    //    - nothing to do here, just return ok  (having checked message source)
    // 3. Locked - has persisted/encrypted keys, but no keys in memory
    //    - needs pin entry to unlock - prompt for pin
    // 4. Unsaved-keys - has no persisted/encrypted keys but does have unsaved keys in memory
    //    - prompt for PIN to secure/encrypt the keys
    // 5. Uninitialised - has no persisted/encrypted keys and no keys in memory
    //    - prompt for mnemonic setup, then onto PIN to secure keys
    // NOTE: a wallet (temporary or not) already unlocked by a *different* source
    // is rejected above, So the branches below only see this source or NONE.
    bool rslt = false;
    if (keychain_has_temporary()) {
        JADE_LOGI("using temporary keychain already present - skipping PIN step");
        JADE_ASSERT(keychain_get());

        if (KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process)) {
            JADE_LOGI("temporary keychain already unlocked by this message-source");
            jade_process_reply_to_message_ok(process);
            rslt = true;
        } else {
            // First use of this temporary wallet
            // Re-set the (same) keychain in order to confirm the 'source'
            // (ie interface) which we will accept receiving messages from.
            JADE_ASSERT(keychain_get_userdata() == SOURCE_NONE);
            JADE_LOGI("First use of temporary keychain, associating with this message-source");
            keychain_set(keychain_get(), process->ctx.source, true);
            jade_process_reply_to_message_ok(process);
            rslt = true;
        }
    } else if (keychain_has_pin()) {
        // Jade is initialised with persisted wallet - if required use PIN to unlock
        if (KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process)) {
            JADE_LOGI("keychain already unlocked by this message-source");
            jade_process_reply_to_message_ok(process);
            rslt = true;
        } else {
            JADE_ASSERT(!keychain_get() || keychain_get_userdata() == SOURCE_NONE);
            JADE_LOGI("keychain locked for this source, requesting pin");
            if (keychain_get()) {
                keychain_clear();
            }
            rslt = get_pin_load_keys(process, suppress_pin_change_confirmation);
        }
    } else {
        // Jade hw is not fully initialised - if we have an 'in-memory' mnemonic
        // then offer to persist that (with PIN and the key derived with a holder)
        if (!keychain_get()) {
            // No (in-memory) mnemonic has been set, offer to do that now
            // (This is not ideal as can take a long time and host app is
            // waiting for a message reply and may time out.)
            JADE_LOGI("no wallet data, requesting mnemonic");
            const bool temporary_restore = false;
            initialise_with_mnemonic(temporary_restore);
        }

        if (!keychain_get()) {
            // No mnemonic entered, fail
            jade_process_reply_to_message_fail(process);
            goto cleanup;
        }

        JADE_LOGI("requesting new pin");
        rslt = set_pin_save_keys(process);
    }

    if (rslt) {
#ifndef CONFIG_DEBUG_MODE
        // If not a debug build, we restrict the hw to this network type
        // (In case it wasn't set at wallet creation/recovery time [older fw])
        keychain_set_network_type_restriction(network_to_type(network_id));
#endif
        JADE_LOGI("Success");
    }

cleanup:
    return;
}
#endif // AMALGAMATED_BUILD
