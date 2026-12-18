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
// device only; the written-down seeds must be at least m, or losing the device would lose the account.  A seed
// with words also has a passphrase: none, one asked for at every unlock, or one kept on the device.
// Slot 1 is the keychain made by initialise_with_mnemonic (mnemonic.c), its passphrase the keychain's setting;
// slots 2 and up are BIP39 seeds, held in 'plan' until the keychain exists.

// main/ui/keyset.c
gui_activity_t* make_keyset_choice_activity(void);
gui_activity_t* make_keyset_start_activity(void);
gui_activity_t* make_keyset_seed_activity(const char* title);
gui_activity_t* make_keyset_replace_activity(const char* title);
gui_activity_t* make_keyset_passphrase_activity(const char* title);

// main/process/mnemonic.c
bool keyset_new_words(uint8_t index, char* mnemonic, size_t len);
bool keyset_enter_words(uint8_t index, char* mnemonic, size_t len);
void keyset_get_passphrase(uint8_t slot, const char* title, char* passphrase, size_t passphrase_len);

// 'index' of a replacement seed in the words the emulator gives in place of the screens (slots use 0 to 14)
#define KEYSET_REPLACE_INDEX 15

typedef enum { HOW_WRITTEN, HOW_DEVICE_ONLY, HOW_WORDS } how_t;
typedef enum { PASS_NONE, PASS_ASK, PASS_KEEP } pass_t;

typedef struct {
    bool planned;
    uint8_t n;
    uint8_t m;
    uint16_t device_only; // bit i - 1: slot i is device only
    keychain_seed_t seeds[KEYCHAIN_SLOTS_MAX - 1]; // slots 2 and up
    pass_t first; // slot 1's passphrase
    char first_passphrase[PASSPHRASE_MAX_LEN + 1];
} keyset_plan_t;

// Made when a set is gathered, freed with keyset_discard
static keyset_plan_t* plan = NULL;

static void plan_clear(void)
{
    if (plan) {
        JADE_WALLY_VERIFY(wally_bzero(plan, sizeof(*plan)));
        plan->n = 1;
        plan->m = 1;
    }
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

// The seed of some words with a passphrase, as a slot 2 or up keeps it: with the words' entropy if the
// passphrase is to be asked for at unlock
static bool words_to_slot(const char* words, const char* passphrase, const pass_t pass, keychain_seed_t* out)
{
    keychain_t keydata = { 0 };
    SENSITIVE_PUSH(&keydata, sizeof(keydata));
    memset(out, 0, sizeof(*out));
    bool ok = keychain_derive_from_mnemonic(words, passphrase, &keydata) && keydata.seed_len == KEYCHAIN_SLOT_SEED_LEN;
    if (ok) {
        memcpy(out->seed, keydata.seed, KEYCHAIN_SLOT_SEED_LEN);
        out->ready = true;
        if (pass == PASS_ASK) {
            size_t len = 0;
            ok = bip39_mnemonic_to_bytes(NULL, words, out->entropy, sizeof(out->entropy), &len) == WALLY_OK
                && (len == BIP39_ENTROPY_LEN_128 || len == BIP39_ENTROPY_LEN_256);
            out->entropy_len = (uint8_t)len;
            out->ask = true;
        }
    }
    SENSITIVE_POP(&keydata);
    return ok;
}

// "Passphrase, seed i": none, one asked for at every unlock, or one kept on the device; the last two are then
// typed.  False if the person backs out.
static bool choose_passphrase(const uint8_t slot, pass_t* pass, char* passphrase)
{
    char title[40];
    snprintf(title, sizeof(title), "Passphrase, seed %u", (unsigned)slot);
    gui_activity_t* const act = make_keyset_passphrase_activity(title);
    gui_set_current_activity(act);
    const int32_t ev_id = gui_activity_wait_button(act, BTN_KEYSET_PASS_NONE);
    passphrase[0] = '\0';
    if (ev_id == BTN_KEYSET_PASS_NONE) {
        *pass = PASS_NONE;
        return true;
    }
    if (ev_id != BTN_KEYSET_PASS_ASK && ev_id != BTN_KEYSET_PASS_KEEP) {
        return false;
    }
    *pass = ev_id == BTN_KEYSET_PASS_ASK ? PASS_ASK : PASS_KEEP;
    snprintf(title, sizeof(title), "Passphrase, seed %u", (unsigned)slot);
    keyset_get_passphrase(slot, title, passphrase, PASSPHRASE_MAX_LEN + 1);
    return true;
}

// Words of slot 'slot' into place, with the passphrase chosen for them (a seed kept on the device only has
// none): slot 1 into the caller's 'mnemonic', the others into the plan as seeds
static bool place_words(const uint8_t slot, const how_t how, const char* words, char* mnemonic)
{
    pass_t pass = PASS_NONE;
    char passphrase[PASSPHRASE_MAX_LEN + 1];
    SENSITIVE_PUSH(passphrase, sizeof(passphrase));
    passphrase[0] = '\0';
    bool ok = how == HOW_DEVICE_ONLY || choose_passphrase(slot, &pass, passphrase);
    if (ok && slot == 1) {
        strcpy(mnemonic, words);
        plan->first = pass;
        strcpy(plan->first_passphrase, passphrase);
    } else if (ok) {
        ok = words_to_slot(words, passphrase, pass, &plan->seeds[slot - 2]);
    }
    SENSITIVE_POP(passphrase);
    return ok;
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
            if (slot_words(slot, n, m, HOW_WORDS, (uint8_t)(slot - 1), words)
                && place_words(slot, HOW_WORDS, words, mnemonic)) {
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
        if (!slot_words(slot, n, m, how, (uint8_t)(slot - 1), words) || !place_words(slot, how, words, mnemonic)) {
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

    plan->planned = true;
    plan->n = n;
    plan->m = m;
    plan->device_only = device_only;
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
    if (!plan) {
        plan = JADE_CALLOC(1, sizeof(*plan));
    }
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

// Slot 1's passphrase for deriving the keychain (the set is gathered), and whether the keychain itself is to
// be stored, not the words' entropy (a passphrase kept on the device)
const char* keyset_first_passphrase(void) { return plan ? plan->first_passphrase : ""; }
bool keyset_first_kept(void) { return plan && plan->first == PASS_KEEP; }

// The slots other than the first go into the keychain made from the first seed's words, and the passphrase
// setting follows slot 1's choice: asked for at every unlock (always), or not (never)
bool keyset_apply(void)
{
    if (!plan || !plan->planned) {
        return true;
    }
    const bool ok = keychain_set_slots(plan->m, plan->device_only, plan->seeds, plan->n - 1);
    if (!ok) {
        plan_clear();
        keychain_clear();
        JADE_LOGE("Two seeds of the key set hold one key");
        await_error_3("Two seeds are the", "same: start over", "with different words");
        return false;
    }
    keychain_set_passphrase_frequency(plan->first == PASS_ASK ? PASSPHRASE_ALWAYS : PASSPHRASE_NEVER);
    keychain_persist_key_flags();
    return true;
}

void keyset_discard(void)
{
    plan_clear();
    free(plan);
    plan = NULL;
}

// After an unlock, the passphrase of each seed that is asked for: slots 2 and up in order, then the old seeds.  A
// seed that comes out as another current one is said so, and asked for again.  False if one cannot be derived.
bool keyset_ask_passphrases(void)
{
    uint8_t slot;
    bool old;
    char passphrase[PASSPHRASE_MAX_LEN + 1];
    SENSITIVE_PUSH(passphrase, sizeof(passphrase));
    bool ok = true;
    while (ok && keychain_passphrase_wanted(&slot, &old)) {
        char title[24];
        if (old) {
            snprintf(title, sizeof(title), "Old seed %u", (unsigned)slot);
        } else {
            snprintf(title, sizeof(title), "Passphrase %u/%u", (unsigned)slot, (unsigned)keychain_slot_count());
        }
        keyset_get_passphrase(slot, title, passphrase, sizeof(passphrase));
        display_processing_message_activity();
        const keychain_seed_result_t ret = keychain_slot_passphrase(slot, old, passphrase);
        if (ret == KEYCHAIN_SEED_SAME) {
            await_error_3("Two seeds come out", "the same: try the", "passphrase again");
        }
        ok = ret != KEYCHAIN_SEED_FAILED;
    }
    SENSITIVE_POP(passphrase);
    return ok;
}

// Replace one seed of an unlocked wallet, one seed or a key set.  The new seed is made or entered, given its
// passphrase, checked against the others, and saved under the wallet key (which the PIN and the holders already
// protect).  The old seed stays beside it, marked old, and can still sign owner actions until it is removed.
// Recognizers still hold the old seed's keys: each must be told to swap (authority_swap).
void keyset_replace_seed(void)
{
    const uint8_t n = keychain_slot_count();
    const uint8_t m = keychain_threshold();
    const uint8_t* const wallet_key = keychain_get_wallet_key();
    if (!keychain_get() || keychain_has_temporary() || !wallet_key) {
        await_error_2("No saved wallet", "to change here");
        return;
    }

    uint8_t slot = 1;
    if (n > 1) {
        char labels[KEYCHAIN_SLOTS_MAX][24];
        for (size_t i = 0; i < n; ++i) {
            snprintf(labels[i], sizeof(labels[i]), "Seed %u of %u", (unsigned)(i + 1), (unsigned)n);
        }
        const size_t pick = pick_item("Replace which", labels, n, 0);
        if (pick == n) {
            return;
        }
        slot = (uint8_t)(pick + 1);
    }
    if (keychain_slot_has_old(slot)) {
        char line[32];
        snprintf(line, sizeof(line), "Seed %u has an old", (unsigned)slot);
        await_error_3(line, "seed: remove it", "first (Options)");
        return;
    }

    char title[24];
    snprintf(title, sizeof(title), "Replace seed %u", (unsigned)slot);
    {
        const char* message[] = { "The old seed is kept", "until you remove it", "in the Options." };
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

    char words[MNEMONIC_BUFLEN];
    SENSITIVE_PUSH(words, sizeof(words));
    char passphrase[PASSPHRASE_MAX_LEN + 1];
    SENSITIVE_PUSH(passphrase, sizeof(passphrase));
    keychain_t keydata = { 0 };
    SENSITIVE_PUSH(&keydata, sizeof(keydata));
    keychain_seed_t seed = { 0 };
    SENSITIVE_PUSH(&seed, sizeof(seed));
    pass_t pass = PASS_NONE;
    passphrase[0] = '\0';
    bool done = false;

    // The seeds written down must still reach the threshold
    uint16_t flags = 0;
    for (uint8_t i = 1; i <= n; ++i) {
        flags |= keychain_slot_device_only(i) ? (uint16_t)(1u << (i - 1)) : 0;
    }
    const uint16_t bit = (uint16_t)(1u << (slot - 1));
    const bool device_only = how == HOW_DEVICE_ONLY;
    if (n - count_bits(device_only ? (flags | bit) : (flags & ~bit)) < m) {
        char line[32];
        snprintf(line, sizeof(line), "%u are needed to sign", (unsigned)m);
        await_error_3("Too few seeds are", "written down:", line);
        goto cleanup;
    }
    if (!slot_words(slot, n, m, how, (uint8_t)(KEYSET_REPLACE_INDEX + slot - 1), words)
        || (!device_only && !choose_passphrase(slot, &pass, passphrase))) {
        goto cleanup;
    }

    bool ok;
    if (slot > 1) {
        ok = words_to_slot(words, passphrase, pass, &seed)
            && keychain_replace_slot(slot, &seed, device_only, wallet_key, KEYCHAIN_WALLET_KEY_LEN);
    } else {
        display_processing_message_activity();
        ok = keychain_derive_from_mnemonic(words, passphrase, &keydata)
            && keychain_replace_first(&keydata, pass == PASS_KEEP ? NULL : words,
                pass == PASS_ASK ? PASSPHRASE_ALWAYS : PASSPHRASE_NEVER, device_only, keychain_get_userdata(),
                wallet_key, KEYCHAIN_WALLET_KEY_LEN);
    }
    if (!ok) {
        JADE_LOGE("Failed to replace seed %u", (unsigned)slot);
        await_error_3("Seed not replaced:", "two seeds the same,", "or not saved");
        goto cleanup;
    }
    done = true;

cleanup:
    SENSITIVE_POP(&seed);
    SENSITIVE_POP(&keydata);
    SENSITIVE_POP(passphrase);
    SENSITIVE_POP(words);
    if (done) {
        char line[32];
        snprintf(line, sizeof(line), "Seed %u replaced.", (unsigned)slot);
        await_message_3(line, "Swap it in at every", "recognizer");
    }
}

// Remove an old seed, kept since a replacement: what is at stake is said, and the default is not to
void keyset_remove_old_seed(void)
{
    const uint8_t n = keychain_slot_count();
    const uint8_t* const wallet_key = keychain_get_wallet_key();
    if (!keychain_get() || keychain_has_temporary() || !wallet_key) {
        await_error_2("No saved wallet", "to change here");
        return;
    }
    char labels[KEYCHAIN_SLOTS_MAX][24];
    uint8_t slots[KEYCHAIN_SLOTS_MAX];
    size_t count = 0;
    for (uint8_t slot = 1; slot <= n; ++slot) {
        if (keychain_slot_has_old(slot)) {
            snprintf(labels[count], sizeof(labels[count]), "Old seed %u", (unsigned)slot);
            slots[count++] = slot;
        }
    }
    if (!count) {
        await_error_2("No old seed", "to remove");
        return;
    }
    const size_t pick = pick_item("Remove which", labels, count, 0);
    if (pick == count) {
        return;
    }
    const uint8_t slot = slots[pick];
    char title[24];
    snprintf(title, sizeof(title), "Remove old seed %u", (unsigned)slot);
    const char* message[] = { "A site without the", "swap may be locked", "out for good." };
    if (!await_yesno_activity_critical(title, message, 3, false)) {
        return;
    }
    if (!keychain_remove_old(slot, wallet_key, KEYCHAIN_WALLET_KEY_LEN)) {
        JADE_LOGE("Failed to remove the old seed %u", (unsigned)slot);
        await_error_2("Old seed not", "removed");
        return;
    }
    char line[32];
    snprintf(line, sizeof(line), "Old seed %u", (unsigned)slot);
    await_message_3(line, "removed from this", "device.");
}
#endif // AMALGAMATED_BUILD
