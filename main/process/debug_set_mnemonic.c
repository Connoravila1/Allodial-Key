#ifndef AMALGAMATED_BUILD
#include "../jade_assert.h"
#include "../keychain.h"
#include "../process.h"
#include "../sensitive.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"

#include <cbor.h>

#include "process_utils.h"

#define LONGEST_WORD 9
#define NUM_OF_WORDS 24
#define NULLSTRING 1
#define MAX_MNEMONIC_LEN (LONGEST_WORD * NUM_OF_WORDS + NULLSTRING)

// Function to expand (and validate) a string of mnemonic words or word-prefixes.
// main/process/mnemonic.c
bool expand_and_validate_mnemonic(
    const uint8_t* bytes, size_t bytes_len, char* buf, size_t buf_len, size_t* written);

#ifdef CONFIG_DEBUG_MODE
void debug_set_mnemonic_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    // We expect a current message to be present
    ASSERT_CURRENT_MESSAGE(process, "debug_set_mnemonic");

    GET_MSG_PARAMS(process);

    uint8_t mnemonic_in[MAX_MNEMONIC_LEN + 1];
    size_t mnemonic_in_len = 0;
    char mnemonic[MNEMONIC_BUFLEN];
    SENSITIVE_PUSH(mnemonic_in, sizeof(mnemonic_in));
    SENSITIVE_PUSH(mnemonic, sizeof(mnemonic));
    char passphrase[PASSPHRASE_MAX_LEN + 1];
    SENSITIVE_PUSH(passphrase, sizeof(passphrase));
    const char* p_passphrase = NULL;
    const uint8_t* seed = NULL;
    size_t written = 0;

    keychain_t keydata = { 0 };
    SENSITIVE_PUSH(&keydata, sizeof(keydata));

    // Get field which can be set to test 'temporary restore' wallet
    bool temporary_wallet = rpc_get_bool_or("temporary_wallet", &params, false);

    // Slightly hacky, can accept a seed or a mnemonic
    if (rpc_has_field_data("seed", &params)) {
        rpc_get_bytes_ptr("seed", &params, &seed, &written);
        if (written != 32 && written != 64) {
            jade_process_reject_message(
                process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract valid seed from parameters");
            goto cleanup;
        }
        keychain_derive_from_seed(seed, written, &keydata);

        // A 'seed' wallet is implicitly always a 'temporary' wallet
        // (as we have no mnemonic entropy to persist)
        temporary_wallet = true;
    } else {
        // Extract the mnemonic data (words or word prefixes) from the message
        // If fetching as a string fails, try fetching as bytes
        rpc_get_string("mnemonic", sizeof(mnemonic_in) - 1, &params, (char*)mnemonic_in, &mnemonic_in_len);
        if (mnemonic_in_len == 0) {
            rpc_get_bytes("mnemonic", sizeof(mnemonic_in) - 1, &params, mnemonic_in, &mnemonic_in_len);
        }
        if (mnemonic_in_len == 0) {
            jade_process_reject_message(
                process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract mnemonic prefixes from parameters");
            goto cleanup;
        }

        // Expand any word prefixes into full words, and validate
        // NOTE: only the English wordlist is supported.
        mnemonic_in[mnemonic_in_len] = '\0';
        size_t written_mnemonic = 0;
        if (!expand_and_validate_mnemonic(mnemonic_in, mnemonic_in_len, mnemonic, sizeof(mnemonic), &written_mnemonic)) {
            jade_process_reject_message(
                process, CBOR_RPC_BAD_PARAMETERS, "Failed to expand mnemonic prefixes into full mnemonic words");
            goto cleanup;
        }

        // Any bip39 passphrase
        if (rpc_has_field_data("passphrase", &params)) {
            written = 0;
            rpc_get_string("passphrase", sizeof(passphrase), &params, passphrase, &written);
            if (written == 0 || written > PASSPHRASE_MAX_LEN) {
                jade_process_reject_message(
                    process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract valid passphrase from parameters");
                goto cleanup;
            }
            p_passphrase = passphrase;
        }

        // Derive a keychain from the passed mnemonic and passphrase
        if (!keychain_derive_from_mnemonic(mnemonic, p_passphrase, &keydata)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Failed to derive keychain from mnemonic");
            goto cleanup;
        }
    }

    // A key set: 'mnemonics' (the words of slots 2 and up, as 'mnemonic' is slot 1), 'threshold' (m), and
    // optionally 'device_only' (a list of slots) and 'passphrases' (a text for each of slots 2 and up, "" for
    // none) - for tests of m of n seeds.  And 'old' ([[slot, mnemonic], ...]): old seeds, with no passphrase, also
    // for one seed.
    uint8_t extra = 0, threshold = 1;
    uint16_t device_only = 0;
    static keychain_seed_t extra_seeds[KEYCHAIN_SLOTS_MAX - 1];
    static keychain_seed_t old_seeds[KEYCHAIN_SLOTS_MAX];
    SENSITIVE_PUSH(extra_seeds, sizeof(extra_seeds));
    SENSITIVE_PUSH(old_seeds, sizeof(old_seeds));
    memset(extra_seeds, 0, sizeof(extra_seeds));
    memset(old_seeds, 0, sizeof(old_seeds));
    if (rpc_has_field_data("mnemonics", &params)) {
        CborValue arr, item;
        size_t len = 0;
        uint32_t m = 1;
        if (!rpc_get_array("mnemonics", &params, &arr, &len) || len < 1 || len >= KEYCHAIN_SLOTS_MAX
            || !rpc_get_uint32("threshold", &params, &m) || m < 1 || m > len + 1
            || cbor_value_enter_container(&arr, &item) != CborNoError) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid mnemonics or threshold");
            goto cleanup_slots;
        }
        CborValue parr, pitem;
        size_t plen = 0;
        const bool has_passphrases = rpc_has_field_data("passphrases", &params);
        if (has_passphrases
            && (!rpc_get_array("passphrases", &params, &parr, &plen) || plen != len
                || cbor_value_enter_container(&parr, &pitem) != CborNoError)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid passphrases");
            goto cleanup_slots;
        }
        for (size_t i = 0; i < len; ++i) {
            char slot_passphrase[PASSPHRASE_MAX_LEN + 1] = "";
            SENSITIVE_PUSH(slot_passphrase, sizeof(slot_passphrase));
            size_t plen_i = sizeof(slot_passphrase) - 1;
            const bool pass_ok = !has_passphrases
                || (cbor_value_is_text_string(&pitem)
                    && cbor_value_copy_text_string(&pitem, slot_passphrase, &plen_i, &pitem) == CborNoError);
            char words[MAX_MNEMONIC_LEN + 1];
            size_t wlen = sizeof(words) - 1;
            char expanded[MNEMONIC_BUFLEN];
            size_t written_words = 0;
            SENSITIVE_PUSH(words, sizeof(words));
            SENSITIVE_PUSH(expanded, sizeof(expanded));
            keychain_t slot_keydata = { 0 };
            SENSITIVE_PUSH(&slot_keydata, sizeof(slot_keydata));
            const bool ok = cbor_value_is_text_string(&item)
                && cbor_value_copy_text_string(&item, words, &wlen, &item) == CborNoError
                && expand_and_validate_mnemonic((const uint8_t*)words, wlen, expanded, sizeof(expanded), &written_words)
                && pass_ok && keychain_derive_from_mnemonic(expanded, slot_passphrase, &slot_keydata)
                && slot_keydata.seed_len == KEYCHAIN_SLOT_SEED_LEN;
            if (ok) {
                memcpy(extra_seeds[i].seed, slot_keydata.seed, KEYCHAIN_SLOT_SEED_LEN);
                extra_seeds[i].ready = true;
            }
            SENSITIVE_POP(&slot_keydata);
            SENSITIVE_POP(expanded);
            SENSITIVE_POP(words);
            SENSITIVE_POP(slot_passphrase);
            if (!ok) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid mnemonics");
                goto cleanup_slots;
            }
        }
        if (rpc_has_field_data("device_only", &params)) {
            CborValue darr, ditem;
            size_t dlen = 0;
            if (!rpc_get_array("device_only", &params, &darr, &dlen) || dlen > len + 1
                || cbor_value_enter_container(&darr, &ditem) != CborNoError) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid device_only");
                goto cleanup_slots;
            }
            for (size_t i = 0; i < dlen; ++i) {
                uint64_t v = 0;
                if (!cbor_value_is_unsigned_integer(&ditem) || cbor_value_get_uint64(&ditem, &v) != CborNoError || v < 1
                    || v > len + 1 || cbor_value_advance(&ditem) != CborNoError) {
                    jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid device_only");
                    goto cleanup_slots;
                }
                device_only |= (uint16_t)(1u << (v - 1));
            }
        }
        extra = (uint8_t)len;
        threshold = (uint8_t)m;
    }
    if (rpc_has_field_data("old", &params)) {
        CborValue arr, item;
        size_t len = 0;
        if (!rpc_get_array("old", &params, &arr, &len) || len > (size_t)extra + 1
            || cbor_value_enter_container(&arr, &item) != CborNoError) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old");
            goto cleanup_slots;
        }
        for (size_t i = 0; i < len; ++i) {
            CborValue pair;
            char words[MAX_MNEMONIC_LEN + 1];
            size_t wlen = sizeof(words) - 1;
            char expanded[MNEMONIC_BUFLEN];
            size_t written_words = 0;
            uint64_t slot = 0;
            SENSITIVE_PUSH(words, sizeof(words));
            SENSITIVE_PUSH(expanded, sizeof(expanded));
            keychain_t old_keydata = { 0 };
            SENSITIVE_PUSH(&old_keydata, sizeof(old_keydata));
            bool ok = cbor_value_is_array(&item) && cbor_value_enter_container(&item, &pair) == CborNoError
                && cbor_value_is_unsigned_integer(&pair) && cbor_value_get_uint64(&pair, &slot) == CborNoError
                && slot >= 1 && slot <= (uint64_t)extra + 1 && !old_seeds[slot - 1].present
                && cbor_value_advance(&pair) == CborNoError && cbor_value_is_text_string(&pair)
                && cbor_value_copy_text_string(&pair, words, &wlen, &pair) == CborNoError && cbor_value_at_end(&pair)
                && cbor_value_leave_container(&item, &pair) == CborNoError
                && expand_and_validate_mnemonic((const uint8_t*)words, wlen, expanded, sizeof(expanded), &written_words)
                && keychain_derive_from_mnemonic(expanded, NULL, &old_keydata)
                && old_keydata.seed_len == KEYCHAIN_SLOT_SEED_LEN;
            if (ok) {
                memcpy(old_seeds[slot - 1].seed, old_keydata.seed, KEYCHAIN_SLOT_SEED_LEN);
                old_seeds[slot - 1].ready = old_seeds[slot - 1].present = true;
            }
            SENSITIVE_POP(&old_keydata);
            SENSITIVE_POP(expanded);
            SENSITIVE_POP(words);
            if (!ok) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old");
                goto cleanup_slots;
            }
        }
    }

    // Pop up a notification that the wallet has been injected
    // (In a 'real' scenario the wallet is not set without some gui activity)
    await_message("Warning: debug wallet");
    vTaskDelay(250 / portTICK_PERIOD_MS);

    // Copy temporary keychain into a new global keychain
    // and remove the restriction on network-types.
    keychain_set(&keydata, (uint8_t)process->ctx.source, temporary_wallet);
    keychain_clear_network_type_restriction();
    // (keychain_set cleared any earlier key set: the wallet has one seed unless slots are given)
    if (extra && !keychain_set_slots(threshold, device_only, extra_seeds, extra)) {
        keychain_clear();
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Two slots hold the same seed");
        goto cleanup_slots;
    }
    for (uint8_t slot = 1; slot <= extra + 1; ++slot) {
        if (old_seeds[slot - 1].present && !keychain_set_old(slot, &old_seeds[slot - 1])) {
            keychain_clear();
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid old");
            goto cleanup_slots;
        }
    }

    // To be consistent with normal wallet setup in mnemonic.c ...
    if (!temporary_wallet) {
        JADE_ASSERT(!seed);

        // We need to cache the root mnemonic entropy as it is this that we will persist
        // encrypted to local flash (requiring a passphrase to derive the wallet master key).
        keychain_cache_mnemonic_entropy(mnemonic);
    }

    jade_process_reply_to_message_ok(process);
    JADE_LOGI("Success");

cleanup_slots:
    SENSITIVE_POP(old_seeds);
    SENSITIVE_POP(extra_seeds);
cleanup:
    SENSITIVE_POP(&keydata);
    SENSITIVE_POP(passphrase);
    SENSITIVE_POP(mnemonic);
    SENSITIVE_POP(mnemonic_in);
    return;
}
#endif // CONFIG_DEBUG_MODE
#endif // AMALGAMATED_BUILD
