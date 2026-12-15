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

    // Pop up a notification that the wallet has been injected
    // (In a 'real' scenario the wallet is not set without some gui activity)
    await_message("Warning: debug wallet");
    vTaskDelay(250 / portTICK_PERIOD_MS);

    // Copy temporary keychain into a new global keychain
    // and remove the restriction on network-types.
    keychain_set(&keydata, (uint8_t)process->ctx.source, temporary_wallet);
    keychain_clear_network_type_restriction();

    // To be consistent with normal wallet setup in mnemonic.c ...
    if (!temporary_wallet) {
        JADE_ASSERT(!seed);

        // We need to cache the root mnemonic entropy as it is this that we will persist
        // encrypted to local flash (requiring a passphrase to derive the wallet master key).
        keychain_cache_mnemonic_entropy(mnemonic);
    }

    jade_process_reply_to_message_ok(process);
    JADE_LOGI("Success");

cleanup:
    SENSITIVE_POP(&keydata);
    SENSITIVE_POP(passphrase);
    SENSITIVE_POP(mnemonic);
    SENSITIVE_POP(mnemonic_in);
    return;
}
#endif // CONFIG_DEBUG_MODE
#endif // AMALGAMATED_BUILD
