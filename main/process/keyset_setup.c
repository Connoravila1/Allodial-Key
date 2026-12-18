#ifndef AMALGAMATED_BUILD
#include <stdio.h>
#include <string.h>

#include <wally_bip39.h>

#include "../button_events.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../process.h"
#include "../sensitive.h"
#include "../ui.h"

#include "process_utils.h"

// Setting up, restoring and changing the seeds of a key set (docs/DESIGN.md): n seeds in slots 1 to n, m of them
// needed to sign.  Each seed is either written down (its words shown and confirmed, or entered) or kept on the
// device only; the written-down seeds must be at least m, or losing the device would lose the account.
// Slot 1 is the keychain made by initialise_with_mnemonic (mnemonic.c) and keeps the BIP39 passphrase; slots 2 and
// up are plain seeds, held in 'plan' until the keychain exists.

// main/ui/keyset.c
gui_activity_t* make_keyset_choice_activity(void);
gui_activity_t* make_keyset_start_activity(void);
gui_activity_t* make_keyset_seed_activity(const char* title);
gui_activity_t* make_keyset_replace_activity(const char* title);

// main/process/mnemonic.c
bool keyset_new_words(uint8_t index, char* mnemonic, size_t len);
bool keyset_enter_words(uint8_t index, char* mnemonic, size_t len);
void get_passphrase(char* passphrase, size_t passphrase_len);

// 'index' of a replacement seed in the words the emulator gives in place of the screens (slots use 0 to 14)
#define KEYSET_REPLACE_INDEX 15

typedef enum { HOW_WRITTEN, HOW_DEVICE_ONLY, HOW_WORDS } how_t;

typedef struct {
    bool planned;
    uint8_t n;
    uint8_t m;
    uint16_t device_only; // bit i - 1: slot i is device only
    uint8_t seeds[KEYCHAIN_SLOTS_MAX - 1][KEYCHAIN_SLOT_SEED_LEN]; // slots 2 and up
} keyset_plan_t;

static keyset_plan_t plan;

static void plan_clear(void)
{
    JADE_WALLY_VERIFY(wally_bzero(&plan, sizeof(plan)));
    plan.n = 1;
    plan.m = 1;
}

static inline unsigned count_bits(const uint16_t v) { return (unsigned)__builtin_popcount(v); }

// A carousel of 'count' labels and a last item 'Back': wheel to move, click to choose.  Returns the index
// (== count for Back).
static size_t pick_item(const char* title, char labels[][24], const size_t count, const size_t initial)
{
    gui_view_node_t* item = NULL;
    gui_activity_t* const act = make_carousel_activity(title, NULL, &item);
    size_t i = initial <= count ? initial : 0;
    gui_set_current_activity(act);
    while (true) {
        gui_update_text(item, i == count ? "Back" : labels[i]);
        int32_t ev_id = ESP_EVENT_ANY_ID;
        if (!gui_activity_wait_event(act, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0)) {
            continue;
        }
        if (ev_id == GUI_WHEEL_LEFT_EVENT) {
            i = (i + count) % (count + 1);
        } else if (ev_id == GUI_WHEEL_RIGHT_EVENT) {
            i = (i + 1) % (count + 1);
        } else if (ev_id == gui_get_click_event()) {
            return i;
        }
    }
}

// How many seeds, and how many of them sign.  False if the user backs out of the whole setup.
static bool keyset_choose(uint8_t* n, uint8_t* m)
{
    gui_activity_t* const act = make_keyset_choice_activity();
    while (true) {
        gui_set_current_activity(act);
        // (the unattended build takes the first, one seed: setup as it always was)
        const int32_t ev_id = gui_activity_wait_button(act, BTN_KEYSET_ONE);
        switch (ev_id) {
        case BTN_KEYSET_ONE:
            *n = 1;
            *m = 1;
            return true;
        case BTN_KEYSET_TWO_OF_THREE:
            *n = 3;
            *m = 2;
            return true;
        case BTN_KEYSET_OTHER: {
            char labels[KEYCHAIN_SLOTS_MAX][24];
            for (size_t i = 0; i < KEYCHAIN_SLOTS_MAX - 1; ++i) {
                snprintf(labels[i], sizeof(labels[i]), "%u seeds", (unsigned)(i + 2));
            }
            const size_t pn = pick_item("How many seeds?", labels, KEYCHAIN_SLOTS_MAX - 1, 1);
            if (pn == KEYCHAIN_SLOTS_MAX - 1) {
                continue;
            }
            const uint8_t seeds = (uint8_t)(pn + 2);
            for (size_t i = 0; i < seeds; ++i) {
                snprintf(labels[i], sizeof(labels[i]), "%u of %u", (unsigned)(i + 1), (unsigned)seeds);
            }
            const size_t pm = pick_item("Needed to sign", labels, seeds, 1);
            if (pm == seeds) {
                continue;
            }
            *n = seeds;
            *m = (uint8_t)(pm + 1);
            return true;
        }
        case BTN_KEYSET_BACK:
            return false;
        default:
            break;
        }
    }
}

// The 12 words of one seed, for slot 'slot' of 'n' ('m' needed to sign)
static bool slot_words(const uint8_t slot, const uint8_t n, const uint8_t m, const how_t how, const uint8_t index,
    char* words)
{
    char line[48];
    switch (how) {
    case HOW_WORDS:
        return keyset_enter_words(index, words, MNEMONIC_BUFLEN);
    case HOW_WRITTEN: {
        snprintf(line, sizeof(line), "Seed %u/%u, need %u", (unsigned)slot, (unsigned)n, (unsigned)m);
        const char* message[] = { line, "Write these words", "down: next screen" };
        return await_continueback_activity(NULL, message, 3, true) && keyset_new_words(index, words, MNEMONIC_BUFLEN);
    }
    case HOW_DEVICE_ONLY: {
        char* fresh = NULL;
        keychain_get_new_mnemonic(&fresh, 12);
        JADE_ASSERT(fresh && strlen(fresh) < MNEMONIC_BUFLEN);
        strcpy(words, fresh);
        JADE_WALLY_VERIFY(wally_free_string(fresh));
        snprintf(line, sizeof(line), "Seed %u/%u, need %u", (unsigned)slot, (unsigned)n, (unsigned)m);
        const char* message[] = { line, "kept on this device", "only: no words" };
        await_message_3(message[0], message[1], message[2]);
        return true;
    }
    }
    return false;
}

// The 64-byte BIP39 seed of some words (no passphrase: that is slot 1's alone)
static bool words_to_seed(const char* words, uint8_t* seed)
{
    keychain_t keydata = { 0 };
    SENSITIVE_PUSH(&keydata, sizeof(keydata));
    const bool ok = keychain_derive_from_mnemonic(words, NULL, &keydata) && keydata.seed_len == KEYCHAIN_SLOT_SEED_LEN;
    if (ok) {
        memcpy(seed, keydata.seed, KEYCHAIN_SLOT_SEED_LEN);
    }
    SENSITIVE_POP(&keydata);
    return ok;
}

// Words of slot 'slot' into place: slot 1 into the caller's 'mnemonic', the others into the plan as seeds
static bool place_words(const uint8_t slot, const char* words, char* mnemonic)
{
    if (slot == 1) {
        strcpy(mnemonic, words);
        return true;
    }
    return words_to_seed(words, plan.seeds[slot - 2]);
}

// Gather one set of 'n' seeds, 'm' needed: false if the user backs out (the choice is made again)
static bool gather_set(const uint8_t n, const uint8_t m, char* mnemonic)
{
    uint16_t entered = 0;
    uint16_t device_only = 0;
    char words[MNEMONIC_BUFLEN];
    SENSITIVE_PUSH(words, sizeof(words));
    bool ok = false;

    gui_activity_t* const start = make_keyset_start_activity();
    gui_set_current_activity(start);
    const int32_t kind = gui_activity_wait_button(start, BTN_KEYSET_NEW);
    if (kind == BTN_KEYSET_RESTORE) {
        // Words for at least m seeds, each given its slot number
        char labels[KEYCHAIN_SLOTS_MAX + 1][24];
        char title[24];
        while (true) {
            const unsigned have = count_bits(entered);
            for (size_t i = 0; i < n; ++i) {
                snprintf(labels[i], sizeof(labels[i]), (entered >> i) & 1 ? "Seed %u: set" : "Seed %u",
                    (unsigned)(i + 1));
            }
            const bool can_finish = have >= m;
            if (can_finish) {
                snprintf(labels[n], sizeof(labels[n]), "Done");
            }
            snprintf(title, sizeof(title), "%u needed, %u set", (unsigned)m, have);
            const size_t count = can_finish ? (size_t)n + 1 : n;
            const size_t pick = pick_item(title, labels, count, can_finish ? n : 0);
            if (pick == count) {
                goto cleanup; // back
            }
            if (pick == n) {
                break; // done
            }
            const uint8_t slot = (uint8_t)(pick + 1);
            if (slot_words(slot, n, m, HOW_WORDS, (uint8_t)(slot - 1), words) && place_words(slot, words, mnemonic)) {
                entered |= (uint16_t)(1u << (slot - 1));
            }
        }
    } else if (kind != BTN_KEYSET_NEW) {
        goto cleanup;
    }

    // How each seed not entered is kept.  At least m must be written down (an entered seed is).
    while (true) {
        device_only = 0;
        for (uint8_t slot = 1; slot <= n; ++slot) {
            if ((entered >> (slot - 1)) & 1) {
                continue;
            }
            char title[40];
            snprintf(title, sizeof(title), "Seed %u/%u, need %u", (unsigned)slot, (unsigned)n, (unsigned)m);
            gui_activity_t* const act = make_keyset_seed_activity(title);
            gui_set_current_activity(act);
            const int32_t ev_id = gui_activity_wait_button(act, BTN_KEYSET_WRITTEN);
            if (ev_id == BTN_KEYSET_DEVICE_ONLY) {
                device_only |= (uint16_t)(1u << (slot - 1));
            } else if (ev_id != BTN_KEYSET_WRITTEN) {
                goto cleanup; // back
            }
        }
        if (n - count_bits(device_only) >= m) {
            break;
        }
        char line[32];
        snprintf(line, sizeof(line), "%u are needed to sign", (unsigned)m);
        const char* message[] = { "Too few seeds are", "written down:", line };
        await_error_3(message[0], message[1], message[2]);
    }

    // The seeds not entered are made now
    for (uint8_t slot = 1; slot <= n; ++slot) {
        if ((entered >> (slot - 1)) & 1) {
            continue;
        }
        const how_t how = (device_only >> (slot - 1)) & 1 ? HOW_DEVICE_ONLY : HOW_WRITTEN;
        if (!slot_words(slot, n, m, how, (uint8_t)(slot - 1), words) || !place_words(slot, words, mnemonic)) {
            goto cleanup;
        }
    }

    // What was chosen, and (after a restore) which seeds are new
    {
        char l1[32], l2[32], l3[32];
        snprintf(l1, sizeof(l1), "%u seeds, %u needed", (unsigned)n, (unsigned)m);
        snprintf(l2, sizeof(l2), "%u written down", (unsigned)(n - count_bits(device_only)));
        snprintf(l3, sizeof(l3), "%u device only", count_bits(device_only));
        const char* message[] = { l1, l2, l3 };
        if (!await_continueback_activity("Key set", message, 3, true)) {
            goto cleanup;
        }
    }
    if (entered && (uint16_t)(~entered & ((1u << n) - 1))) {
        char list[48] = "";
        size_t at = 0;
        for (uint8_t slot = 1; slot <= n && at + 4 < sizeof(list); ++slot) {
            if (!((entered >> (slot - 1)) & 1)) {
                at += (size_t)snprintf(list + at, sizeof(list) - at, "%s%u", at ? " " : "", (unsigned)slot);
            }
        }
        char l1[64];
        snprintf(l1, sizeof(l1), "New seeds: %s", list);
        await_message_3(l1, "Swap them in at every", "recognizer");
    }

    plan.planned = true;
    plan.n = n;
    plan.m = m;
    plan.device_only = device_only;
    ok = true;

cleanup:
    if (!ok) {
        plan_clear();
    }
    SENSITIVE_POP(words);
    return ok;
}

bool keyset_gather(char* mnemonic, const size_t len, bool* single)
{
    JADE_ASSERT(mnemonic && len == MNEMONIC_BUFLEN && single);
    plan_clear();
    *single = true;
    while (true) {
        uint8_t n = 1, m = 1;
        if (!keyset_choose(&n, &m)) {
            return false;
        }
        if (n == 1) {
            return true;
        }
        if (gather_set(n, m, mnemonic)) {
            *single = false;
            return true;
        }
    }
}

// The slots other than the first go into the keychain made from the first seed's words
bool keyset_apply(void)
{
    if (!plan.planned) {
        return true;
    }
    const bool ok = keychain_set_slots(plan.m, plan.device_only, plan.seeds, plan.n - 1);
    plan_clear();
    if (!ok) {
        keychain_clear();
        JADE_LOGE("Two seeds of the key set hold one key");
        await_error_3("Two seeds are the", "same: start over", "with different words");
    }
    return ok;
}

void keyset_discard(void) { plan_clear(); }

// Replace one seed of an unlocked key set.  The new seed is made or entered, checked against the others, saved
// under the wallet key (which the PIN and the holders already protect), and so the old one is gone from storage.
// Recognizers still hold the old seed's keys: each must be told to swap (authority_swap).
void keyset_replace_seed(void)
{
    const uint8_t n = keychain_slot_count();
    const uint8_t m = keychain_threshold();
    const uint8_t* const wallet_key = keychain_get_wallet_key();
    if (!keychain_get() || n < 2 || keychain_has_temporary() || !wallet_key) {
        await_error_2("No key set", "to change here");
        return;
    }
    if (m == n) {
        // Every seed signs every swap, the replaced one too: once it is wiped here no recognizer would take the new
        // one, and the accounts would be lost
        await_error_3("Every seed must sign,", "so none can be", "replaced here");
        return;
    }

    char labels[KEYCHAIN_SLOTS_MAX][24];
    for (size_t i = 0; i < n; ++i) {
        snprintf(labels[i], sizeof(labels[i]), "Seed %u of %u", (unsigned)(i + 1), (unsigned)n);
    }
    const size_t pick = pick_item("Replace which", labels, n, 0);
    if (pick == n) {
        return;
    }
    const uint8_t slot = (uint8_t)(pick + 1);

    char title[24];
    snprintf(title, sizeof(title), "Replace seed %u", (unsigned)slot);
    {
        const char* message[] = { "The old seed is wiped", "from this device and", "cannot be recovered." };
        if (!await_yesno_activity_critical(title, message, 3, false)) {
            return;
        }
    }
    gui_activity_t* const act = make_keyset_replace_activity(title);
    gui_set_current_activity(act);
    const int32_t ev_id = gui_activity_wait_button(act, BTN_KEYSET_BACK);
    how_t how;
    if (ev_id == BTN_KEYSET_WRITTEN) {
        how = HOW_WRITTEN;
    } else if (ev_id == BTN_KEYSET_DEVICE_ONLY) {
        how = HOW_DEVICE_ONLY;
    } else if (ev_id == BTN_KEYSET_WORDS) {
        how = HOW_WORDS;
    } else {
        return;
    }

    // The old state, kept to put back if the new seed cannot be saved
    static uint8_t old_seeds[KEYCHAIN_SLOTS_MAX - 1][KEYCHAIN_SLOT_SEED_LEN];
    static uint8_t new_seeds[KEYCHAIN_SLOTS_MAX - 1][KEYCHAIN_SLOT_SEED_LEN];
    SENSITIVE_PUSH(old_seeds, sizeof(old_seeds));
    SENSITIVE_PUSH(new_seeds, sizeof(new_seeds));
    keychain_t old_keydata = { 0 };
    SENSITIVE_PUSH(&old_keydata, sizeof(old_keydata));
    char words[MNEMONIC_BUFLEN];
    SENSITIVE_PUSH(words, sizeof(words));
    char passphrase[PASSPHRASE_MAX_LEN + 1];
    SENSITIVE_PUSH(passphrase, sizeof(passphrase));
    keychain_t keydata = { 0 };
    SENSITIVE_PUSH(&keydata, sizeof(keydata));

    uint16_t old_flags = 0;
    keychain_slots_export(old_seeds, &old_flags);
    memcpy(new_seeds, old_seeds, sizeof(new_seeds));
    memcpy(&old_keydata, keychain_get(), sizeof(old_keydata));
    const uint8_t userdata = keychain_get_userdata();
    const uint16_t bit = (uint16_t)(1u << (slot - 1));
    const uint16_t new_flags = how == HOW_DEVICE_ONLY ? (old_flags | bit) : (old_flags & ~bit);
    bool done = false;

    if (n - count_bits(new_flags) < m) {
        char line[32];
        snprintf(line, sizeof(line), "%u are needed to sign", (unsigned)m);
        await_error_3("Too few seeds are", "written down:", line);
        goto cleanup;
    }
    if (!slot_words(slot, n, m, how, (uint8_t)(KEYSET_REPLACE_INDEX + slot - 1), words)) {
        goto cleanup;
    }

    bool ok;
    if (slot > 1) {
        ok = words_to_seed(words, new_seeds[slot - 2]) && keychain_set_slots(m, new_flags, new_seeds, n - 1)
            && keychain_store_slots(wallet_key, KEYCHAIN_WALLET_KEY_LEN);
    } else {
        // The keychain itself (with the passphrase, if one is asked for): a new keychain wipes the slots, which
        // are then put back with the new flags
        passphrase[0] = '\0';
        get_passphrase(passphrase, sizeof(passphrase));
        display_processing_message_activity();
        ok = keychain_derive_from_mnemonic(words, passphrase, &keydata);
        if (ok) {
            keychain_set(&keydata, userdata, false);
            ok = keychain_set_slots(m, new_flags, old_seeds, n - 1);
        }
        if (ok) {
            keychain_cache_mnemonic_entropy(words); // what is stored is the words' entropy, as at setup
            ok = keychain_store(wallet_key, KEYCHAIN_WALLET_KEY_LEN);
            keychain_set(keychain_get(), userdata, false); // (drops the cached entropy)
        }
    }
    if (!ok) {
        // Put the old key set back, in memory and in storage
        JADE_LOGE("Failed to replace seed %u", (unsigned)slot);
        if (slot == 1) {
            keychain_set(&old_keydata, userdata, false);
        }
        const bool put_back = keychain_set_slots(m, old_flags, old_seeds, n - 1);
        JADE_ASSERT(put_back);
        if (slot > 1 && !keychain_store_slots(wallet_key, KEYCHAIN_WALLET_KEY_LEN)) {
            JADE_LOGE("Failed to put back the old key set in storage");
        }
        await_error_3("Seed not replaced:", "two seeds the same,", "or not saved");
        goto cleanup;
    }
    done = true;

cleanup:
    SENSITIVE_POP(&keydata);
    SENSITIVE_POP(passphrase);
    SENSITIVE_POP(words);
    SENSITIVE_POP(&old_keydata);
    SENSITIVE_POP(new_seeds);
    SENSITIVE_POP(old_seeds);
    if (done) {
        char line[32];
        snprintf(line, sizeof(line), "Seed %u replaced.", (unsigned)slot);
        await_message_3(line, "Swap it in at every", "recognizer");
    }
}
#endif // AMALGAMATED_BUILD
