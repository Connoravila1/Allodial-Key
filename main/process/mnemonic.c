#ifndef AMALGAMATED_BUILD
#include <wally_bip39.h>

#include "../button_events.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../process.h"
#include "../random.h"
#include "../sensitive.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../utils/util.h"

#include "process_utils.h"

#define MAX_NUM_FINAL_WORDS 128
#define NUM_WORDS_SELECT 10
#define WORD_ENTRY_KEYS_LEN 26

#define WORDLIST_PASSPHRASE_MAX_WORDS 10

typedef enum { MNEMONIC_SIMPLE, MNEMONIC_ADVANCED, WORDLIST_PASSPHRASE } wordlist_purpose_t;

// The title of the screens that take a wordlist passphrase
static const char* passphrase_title = "Enter Passphrase";

// main/process/keyset_setup.c
bool keyset_gather(char* mnemonic, size_t len, bool* single);
const char* keyset_first_passphrase(void);
bool keyset_first_kept(void);
bool keyset_apply(void);
void keyset_discard(void);

// main/ui/mnemonic.c
gui_activity_t* make_mnemonic_setup_type_activity(void);
gui_activity_t* make_mnemonic_setup_method_activity(bool advanced);
gui_activity_t* make_new_mnemonic_activity(void);
gui_activity_t* make_restore_mnemonic_activity(bool temporary_restore);
gui_activity_t* make_restore_mnemonic_method_activity(size_t nwords);

void make_show_mnemonic_activities(gui_activity_t** first_activity_ptr, gui_activity_t** last_activity_ptr,
    const char* mnemonic, uint16_t word_offs[], size_t nwords);
gui_activity_t* make_confirm_mnemonic_word_activity(gui_view_node_t** text_box_ptr, uint8_t first_word_index,
    uint8_t offset_word_to_confirm, const char* mnemonic, uint16_t word_offs[], size_t nwords);
gui_activity_t* make_enter_wordlist_word_activity(gui_view_node_t** titletext, bool show_enter_btn,
    gui_view_node_t** textbox, gui_view_node_t** backspace, gui_view_node_t** enter, gui_view_node_t** keys,
    size_t keys_len);
gui_activity_t* make_calculate_final_word_activity(void);

gui_activity_t* make_confirm_passphrase_activity(const char* passphrase, gui_view_node_t** textbox);

// Checks if the given number of mnemonic words is supported by this implementation
static inline bool is_valid_mnemonic_length(const size_t nwords) { return nwords == 12 || nwords == 24; }

// Returns the size of a buffer needed for storing the given number of mnemonic words
static inline size_t mnemonic_buffer_size(const size_t nwords) { return (MNEMONIC_MAX_WORD_LEN + 1) * nwords; }

// Function to change the mnemonic word separator and provide offsets to
// the start of the words.  Used when confirming one word at a time.
static void change_mnemonic_word_separator(char* mnemonic, const size_t len, const char old_separator,
    const char new_separator, uint16_t word_offs[], const size_t nwords)
{
    JADE_ASSERT(mnemonic && len < 16384u && word_offs);

    size_t word = 0, i = 0;
    for (/*nothing*/; i < len && word < nwords; ++i, ++word) {
        word_offs[word] = i; // Offset of the start of each word
        for (/*nothing*/; i < len; ++i) {
            if (mnemonic[i] == old_separator) {
                mnemonic[i] = new_separator;
                break;
            }
        }
    }
    JADE_ASSERT(word == nwords && i == len + 1);
}

// Helper to display mnemonic words, and then have the user confirm some
// NOTE: this function replaces spaces with \0's in the passed mnemonic!
static bool display_confirm_mnemonic(const size_t nwords, char* mnemonic, const size_t mnemonic_len)
{
    // Support 12-word and 24-word mnemonics only
    JADE_ASSERT(is_valid_mnemonic_length(nwords) && mnemonic);

    // Show the warning banner screen, user to confirm
    {
        const char* message[] = { "These words are your", "wallet. Keep them", "protected and offline." };
        if (!await_continueback_activity(NULL, message, 3, true)) {
            // Abandon before we begin
            return false;
        }
    }

    // Change the word separator to a null so we can treat each word as a terminated string.
    uint16_t word_offs[MNEMONIC_MAXWORDS]; // large enough for 12 and 24 word mnemonic
    change_mnemonic_word_separator(mnemonic, mnemonic_len, ' ', '\0', word_offs, nwords);
    bool mnemonic_confirmed = false;

    // create the "show mnemonic" activities only once and then reuse them
    gui_activity_t* first_activity = NULL;
    gui_activity_t* last_activity = NULL;
    make_show_mnemonic_activities(&first_activity, &last_activity, mnemonic, word_offs, nwords);
    JADE_ASSERT(first_activity && last_activity);

    while (!mnemonic_confirmed) {
        gui_set_current_activity(first_activity);
        int32_t ev_id;
        while (true) {
            ev_id = ESP_EVENT_ANY_ID;
            if (sync_await_single_event(GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0) != ESP_OK) {
                continue;
            }
            if (ev_id == BTN_MNEMONIC_EXIT) {
                // User abandoned
                JADE_LOGD("user abandoned noting mnemonic");
                goto cleanup;
            }
            if (ev_id == BTN_MNEMONIC_VERIFY) {
                // User ready to verify mnemonic
                JADE_LOGD("moving on to confirm mnemonic");
                break;
            }
        }

        // Confirm the mnemonic - show groups of three consecutive words
        // and have user confirm one of them at random.
        // Ensures all words are at the very least displayed.
        mnemonic_confirmed = true; // will be set to false if wrong word selected
        const size_t num_words_options = nwords == MNEMONIC_MAXWORDS ? 8 : 6;
        for (size_t i = 0; i < nwords; i += 3) {
            const size_t offset_word_to_confirm = get_uniform_random_byte(3);
            const size_t selected = i + offset_word_to_confirm;
            gui_view_node_t* textbox = NULL;
            gui_activity_t* const confirm_act
                = make_confirm_mnemonic_word_activity(&textbox, i, offset_word_to_confirm, mnemonic, word_offs, nwords);
            JADE_LOGD("selected = %u", (unsigned int)selected);

            // Pick some other words from the mnemonic as options, but avoid
            // the words currently displayed on screen (neighbouring words).
            // Large enough for 12 and 24 word mnemonic
            bool already_picked[MNEMONIC_MAXWORDS] = { false };
            already_picked[i] = true;
            already_picked[i + 1] = true;
            already_picked[i + 2] = true;

            // Large enough for 12 and 24 word mnemonic
            // (Only really needs to be as big as 'num_words_options' so MAXWORDS is plenty)
            size_t random_words[MNEMONIC_MAXWORDS] = { 0 };
            random_words[0] = selected;

            for (size_t j = 1; j < num_words_options; ++j) {
                size_t new_word;
                do {
                    new_word = get_uniform_random_byte(nwords);
                } while (already_picked[new_word]);

                already_picked[new_word] = true;
                random_words[j] = new_word;
            }

            // set the first word
            uint8_t index = get_uniform_random_byte(num_words_options);
            gui_update_text(textbox, mnemonic + word_offs[random_words[index]]);

            gui_set_current_activity(confirm_act);

            bool stop = false;
            while (!stop) {
                // wait for a GUI event
                ev_id = ESP_EVENT_ANY_ID;
                gui_activity_wait_event(confirm_act, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);

                switch (ev_id) {
                case GUI_WHEEL_LEFT_EVENT:
                    index = (index + num_words_options - 1) % num_words_options;
                    gui_update_text(textbox, mnemonic + word_offs[random_words[index]]);
                    break;

                case GUI_WHEEL_RIGHT_EVENT:
                    index = (index + 1) % num_words_options;
                    gui_update_text(textbox, mnemonic + word_offs[random_words[index]]);
                    break;

                default:
                    // Stop the loop on a 'click' event
                    stop = (ev_id == gui_get_click_event());
                    break;
                }
            }

            JADE_LOGD("selected word at index %u", index);

            // the wrong word has been selected
            if (random_words[index] != selected) {
                await_error_3("Incorrect. Check your", "recovery phrase and", "try again.");
                mnemonic_confirmed = false;
                break;
            }
        }
    }

    JADE_ASSERT(mnemonic_confirmed);
    JADE_LOGD("mnemonic confirmed");

cleanup:
    return mnemonic_confirmed;
}

// NOTE: only the English wordlist is supported.
static bool mnemonic_new(const size_t nwords, char* mnemonic, const size_t mnemonic_len)
{
    // Support 12-word and 24-word mnemonics only
    JADE_ASSERT(is_valid_mnemonic_length(nwords) && mnemonic && mnemonic_len == MNEMONIC_BUFLEN);

    // Generate and show the mnemonic - NOTE: only the English wordlist is supported.
    char* new_mnemonic = NULL;
    keychain_get_new_mnemonic(&new_mnemonic, nwords);
    JADE_ASSERT(new_mnemonic);
    const size_t new_mnemonic_len = strnlen(new_mnemonic, MNEMONIC_BUFLEN);
    SENSITIVE_PUSH(new_mnemonic, new_mnemonic_len);
    JADE_ASSERT(new_mnemonic_len < MNEMONIC_BUFLEN); // buffer should be large enough for any mnemonic

    // Copy into output buffer
    strcpy(mnemonic, new_mnemonic);

    // Have user view and confirm mnemonic words
    const bool mnemonic_confirmed = display_confirm_mnemonic(nwords, new_mnemonic, new_mnemonic_len);

    SENSITIVE_POP(new_mnemonic);
    JADE_WALLY_VERIFY(wally_free_string(new_mnemonic));

    return mnemonic_confirmed;
}

// NOTE: only the English wordlist is supported.
static void enable_relevant_chars(const bool is_mnemonic, const char* word, const size_t word_len,
    const size_t* filter_word_list, const size_t filter_word_list_size, gui_activity_t* act, gui_view_node_t* backspace,
    gui_view_node_t* enter, gui_view_node_t** btns, const size_t btns_len)
{
    // word_len may be zero if no word entered as yet
    // input_wordlist is optional
    JADE_ASSERT(word && (filter_word_list || !filter_word_list_size));
    // btns_len is expected to be 26 (A->Z)
    JADE_ASSERT(act && backspace && enter && btns && btns_len == 26);
    JADE_ASSERT(backspace->activity == act && enter->activity == act);

    JADE_LOGD("word = %s, word_len = %u", word, (unsigned int)word_len);

    // Enable enter if a) not entering a mnemonic, and b) not part-way through entering a word
    // Enable backspace in all cases.
    gui_set_active(enter, !is_mnemonic && !word_len);
    gui_set_active(backspace, true);

    // TODO: are there any invalid characters to start the word?

    // No characters currently selected (ie. no word stem)
    bool enabled[26] = { false };
    uint8_t num_enabled = 0;

    // If an 'filter_word_list' is passed, we iterate that and use the entries as a lookup
    // into the bip39 wordlist - if not passed we iterate the entire bip39 wordlist directly.
    const size_t limit = filter_word_list ? filter_word_list_size : BIP39_WORDLIST_LEN;
    for (size_t index = 0; index < limit; ++index) {
        const size_t wordlist_index = filter_word_list ? filter_word_list[index] : index;
        JADE_ASSERT(wordlist_index < BIP39_WORDLIST_LEN);

        // TODO: check strlen(wordlist_extracted)
        const char* wordlist_extracted = bip39_get_word_by_index(NULL, wordlist_index);
        JADE_ASSERT(wordlist_extracted);

        // If we have the first letter(s) typed, we can a) skip all preceding words
        // and also b) exit once we have passed beyond the relevant words.
        if (word_len > 0) {
            const int32_t res = strncmp(wordlist_extracted, word, word_len);
            if (res < 0) {
                // Not yet reached words with 'word' stem - loop to next word
                continue;
            } else if (res > 0) {
                // Gone past words with 'word' stem - may as well break
                break;
            }
        }

        // Wordlist word starts with given 'word' stem
        // See what the next letter is, and ensure that character is enabled
        // (Consider first letter of word if no given stem).
        const size_t char_index = wordlist_extracted[word_len] - 'a';
        if (!enabled[char_index]) {
            enabled[char_index] = true;
            ++num_enabled;
        }
    }
    JADE_ASSERT(num_enabled > 0);

    // Select a random active letter as the selected one
    uint8_t iselected = get_uniform_random_byte(num_enabled);
    gui_view_node_t* selected = NULL;
    for (size_t i = 0; i < btns_len; ++i) {
        JADE_ASSERT(btns[i]->activity == act);

        // Set item to select
        if (enabled[i] && !iselected--) {
            JADE_ASSERT(!selected);
            selected = btns[i];
        }
    }
    JADE_ASSERT(selected);

    // Update the ui
    gui_activity_set_active_selection(act, btns, btns_len, enabled, selected);
}

// NOTE: only the English wordlist is supported.
static size_t valid_words(const char* word, const size_t word_len, const size_t* filter_word_list,
    const size_t filter_word_list_size, size_t* output_word_list, const size_t output_word_list_len, bool* exact_match)
{
    // word_len may be zero if no word entered as yet
    // input_wordlist is optional
    JADE_ASSERT(word && (filter_word_list || !filter_word_list_size));
    JADE_ASSERT(output_word_list && output_word_list_len && exact_match);

    *exact_match = false;
    size_t num_possible_words = 0;

    // If no word stem or filter_word_list is given we can trivially return 'the whole wordlist'
    if (!word_len && !filter_word_list) {
        for (size_t i = 0; i < output_word_list_len; ++i) {
            output_word_list[i] = i;
        }
        return BIP39_WORDLIST_LEN;
    }

    // Otherwise we need to check the word prefixes match
    // If an 'filter_word_list' is passed, we iterate that and use the entries as a lookup
    // into the bip39 wordlist - if not passed we iterate the entire bip39 wordlist directly.
    const size_t limit = filter_word_list ? filter_word_list_size : BIP39_WORDLIST_LEN;
    for (size_t index = 0; index < limit; ++index) {
        const size_t wordlist_index = filter_word_list ? filter_word_list[index] : index;
        JADE_ASSERT(wordlist_index < BIP39_WORDLIST_LEN);

        // TODO: check strlen(wordlist_extracted)
        const char* wordlist_extracted = bip39_get_word_by_index(NULL, wordlist_index);
        JADE_ASSERT(wordlist_extracted);

        // Test if passed 'word' is a valid prefix of the wordlist word
        const int32_t res = strncmp(wordlist_extracted, word, word_len);

        if (res < 0) {
            // No there yet, continue to next word
            continue;
        } else if (res > 0) {
            // Too late - gone past word - may as well abandon
            break;
        }

        // If prefix matches, see if it is an exact match for the entire word
        // (ie. word lengths are also same)
        if (wordlist_extracted[word_len] == '\0') {
            JADE_ASSERT(!num_possible_words); // should only happen on first match ...
            JADE_ASSERT(!*exact_match); // and so should only happen at most once!
            *exact_match = true;
        }

        // Return at most first output_word_list_len compatible words
        if (num_possible_words < output_word_list_len) {
            output_word_list[num_possible_words] = wordlist_index;
        }

        ++num_possible_words;
    }

    return num_possible_words;
}

// NOTE: only the English wordlist is supported.
static size_t valid_final_words(const char** mnemonic_words, const size_t num_mnemonic_words,
    size_t* possible_word_list, const size_t possible_word_list_len)
{
    JADE_ASSERT(mnemonic_words && num_mnemonic_words < SIZE_MAX && is_valid_mnemonic_length(num_mnemonic_words + 1));
    JADE_ASSERT(possible_word_list && possible_word_list_len);

    // Copy the mnemonic-thus-far into a work area
    char buf[MNEMONIC_BUFLEN];
    SENSITIVE_PUSH(buf, sizeof(buf));
    size_t offset = 0;
    for (size_t i = 0; i < num_mnemonic_words; ++i) {
        const size_t remaining = sizeof(buf) - offset;
        const int ret = snprintf(buf + offset, remaining, "%s", mnemonic_words[i]);
        JADE_ASSERT(ret > 0 && ret < remaining);
        offset += ret;
        buf[offset++] = ' ';
    }

    size_t num_possible_words = 0;
    for (size_t wordlist_index = 0; wordlist_index < BIP39_WORDLIST_LEN; ++wordlist_index) {
        const char* wordlist_extracted = bip39_get_word_by_index(NULL, wordlist_index);
        JADE_ASSERT(wordlist_extracted);
        const size_t remaining = sizeof(buf) - offset;
        const int ret = snprintf(buf + offset, remaining, "%s", wordlist_extracted);
        JADE_ASSERT(ret >= 3 && ret < remaining && buf[offset + ret] == '\0');

        if (bip39_mnemonic_validate(NULL, buf) == WALLY_OK) {
            // Return first possible_word_list_len valid words
            if (num_possible_words < possible_word_list_len) {
                possible_word_list[num_possible_words] = wordlist_index;
            }
            ++num_possible_words;
        }
    }

    SENSITIVE_POP(buf);
    return num_possible_words;
}

typedef enum { FINAL_WORD_EXISTING, FINAL_WORD_CALCULATE } final_word_action_t;

static final_word_action_t select_final_word_action(void)
{
    gui_activity_t* const act = make_calculate_final_word_activity();
    while (true) {
        gui_set_current_activity(act);

        int32_t ev_id = GUI_BUTTON_EVENT_NONE;
        if (gui_activity_wait_event(act, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0)) {
            if (ev_id == BTN_MNEMONIC_FINAL_WORD_EXISTING) {
                return FINAL_WORD_EXISTING;
            } else if (ev_id == BTN_MNEMONIC_FINAL_WORD_CALCULATE) {
                return FINAL_WORD_CALCULATE;
            }
        }
    }
}

static size_t calculate_valid_final_words(
    const char* wordlist_words[], const size_t word_index, const size_t nwords, size_t* final_words)
{
    JADE_ASSERT(wordlist_words && is_valid_mnemonic_length(nwords) && word_index == nwords - 1 && final_words);

    const size_t num_words = valid_final_words(wordlist_words, word_index, final_words, MAX_NUM_FINAL_WORDS);
    JADE_ASSERT(num_words == (nwords == 12 ? 128 : 8)); // expected due to checksum bits
    return num_words;
}

static void write_wordlist_words(
    const char* wordlist_words[], const size_t nwords, char* output, const size_t output_len)
{
    JADE_ASSERT(wordlist_words && nwords <= MNEMONIC_MAXWORDS);
    JADE_ASSERT(output && output_len >= mnemonic_buffer_size(nwords));

    output[0] = '\0';
    size_t offset = 0;
    for (size_t word_index = 0; word_index < nwords; ++word_index) {
        JADE_ASSERT(wordlist_words[word_index]);
        if (offset > 0) {
            output[offset++] = ' ';
        }
        const int ret = snprintf(output + offset, output_len - offset, "%s", wordlist_words[word_index]);
        JADE_ASSERT(ret > 0 && ret < output_len - offset);
        offset += ret;
    }
}

typedef enum { WORDLIST_WORD_SELECTED, WORDLIST_WORD_BACKSPACE, WORDLIST_WORD_DONE } wordlist_word_result_t;

// Nodes shared by the keyboard and carousel used to select a BIP39 word.
typedef struct {
    gui_activity_t* enter_word_activity;
    gui_view_node_t* titletext;
    gui_view_node_t* textbox;
    gui_view_node_t* backspace;
    gui_view_node_t* enter;
    gui_view_node_t* keys[WORD_ENTRY_KEYS_LEN];
    gui_activity_t* choose_word_activity;
    gui_view_node_t* label;
    gui_view_node_t* text_selection;
} word_entry_ui_t;

static void make_word_entry_ui(word_entry_ui_t* ui, const bool show_enter_btn, const char* select_word_title)
{
    JADE_ASSERT(ui && select_word_title);

    ui->enter_word_activity = make_enter_wordlist_word_activity(
        &ui->titletext, show_enter_btn, &ui->textbox, &ui->backspace, &ui->enter, ui->keys, WORD_ENTRY_KEYS_LEN);
    JADE_ASSERT(ui->enter);
    ui->enter->is_active = show_enter_btn;

    ui->choose_word_activity = make_carousel_activity(select_word_title, &ui->label, &ui->text_selection);
}

static wordlist_word_result_t select_wordlist_word(const bool is_mnemonic, const size_t word_index,
    const char* wordlist_words[], const size_t* p_filter_words, const size_t num_filter_words,
    const bool random_first_selection_word, word_entry_ui_t* ui, const char** selected_word)
{
    JADE_ASSERT(word_index < MNEMONIC_MAXWORDS && wordlist_words);
    JADE_ASSERT(!p_filter_words == !num_filter_words); // p_filter_words and num_filter_words are optional
    JADE_ASSERT(ui && ui->enter_word_activity && ui->textbox && ui->backspace && ui->enter && ui->choose_word_activity
        && ui->label && ui->text_selection);
    JADE_ASSERT(selected_word);
    *selected_word = NULL;

    size_t char_index = 0;
    char word[MNEMONIC_MAX_WORD_LEN + 1] = { 0 };
    SENSITIVE_PUSH(word, sizeof(word));
    gui_update_text(ui->textbox, word);
    size_t possible_word_list[NUM_WORDS_SELECT];
    SENSITIVE_PUSH(possible_word_list, sizeof(possible_word_list));
    wordlist_word_result_t result = WORDLIST_WORD_DONE;

    while (true) {
        JADE_ASSERT(char_index < 6); // must have found a word by then!

        bool exact_match = false; // not interested in any case
        const size_t possible_words = valid_words(
            word, char_index, p_filter_words, num_filter_words, possible_word_list, NUM_WORDS_SELECT, &exact_match);
        JADE_ASSERT(possible_words > 0);

        bool selected_backspace = false;
        if (possible_words <= NUM_WORDS_SELECT) {
            // 'Small' number of words - allow user to select from these words
            char choose_word_title[16]; // sufficient
            const int ret = snprintf(
                choose_word_title, sizeof(choose_word_title), "Select word %u", (unsigned int)(word_index + 1));
            JADE_ASSERT(ret > 0 && ret < sizeof(choose_word_title));
            gui_update_text(ui->label, choose_word_title);

            bool stop = false;
            size_t selected = random_first_selection_word ? get_uniform_random_byte(possible_words) : 0;
            const char* wordlist_extracted = NULL;
            while (!stop) {
                JADE_ASSERT(selected <= possible_words && !wordlist_extracted);

                // Update current selection
                if (selected == possible_words) { // delete
                    gui_set_text_font(ui->text_selection, DEJAVU24_FONT);
                    gui_update_text(ui->text_selection, "|");
                } else {
                    // word from wordlist
                    wordlist_extracted = bip39_get_word_by_index(NULL, possible_word_list[selected]);
                    JADE_ASSERT(wordlist_extracted);
                    gui_set_text_font(ui->text_selection, GUI_DEFAULT_FONT);
                    gui_update_text(ui->text_selection, wordlist_extracted);
                }

                // Ensure activity displayed
                gui_set_current_activity(ui->choose_word_activity);

                int32_t ev_id = GUI_BUTTON_EVENT_NONE;
                gui_activity_wait_event(ui->choose_word_activity, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);

                switch (ev_id) {
                case GUI_WHEEL_LEFT_EVENT:
                    // Avoid unsigned wrapping below zero
                    selected = (selected + (possible_words + 1) - 1) % (possible_words + 1);
                    break;

                case GUI_WHEEL_RIGHT_EVENT:
                    selected = (selected + 1) % (possible_words + 1);
                    break;

                default:
                    // Stop the loop on a 'click' event
                    stop = (ev_id == gui_get_click_event());
                }

                // If looping to new word, NULL the current word
                if (!stop && wordlist_extracted) {
                    wordlist_extracted = NULL;
                }
            } // while !stop

            // Word (or backspace) selected
            JADE_ASSERT(selected <= possible_words);
            selected_backspace = (selected == possible_words);

            if (!selected_backspace) {
                JADE_ASSERT(wordlist_extracted);
                *selected_word = wordlist_extracted;
                result = WORDLIST_WORD_SELECTED;
                break;
            }
        } else {
            // 'Large' number of words for any typed stem - use keyboard screen to further restrict words

            // Update the typed word and ensure activity set as current
            if (is_mnemonic) {
                // For a mnemonic, show only the current word
                gui_update_text(ui->textbox, word);
            } else {
                // Otherwise show last 3 words
                char buf[32]; // sufficient
                SENSITIVE_PUSH(buf, sizeof(buf));
                const char* shown[3] = { "", "", "" };
                if (word_index == 0) {
                    shown[0] = word;
                } else if (word_index == 1) {
                    shown[0] = wordlist_words[0];
                    shown[1] = word;
                } else if (word_index == 2) {
                    shown[0] = wordlist_words[word_index - 2];
                    shown[1] = wordlist_words[word_index - 1];
                    shown[2] = word;
                } else if (char_index == 0) {
                    shown[0] = wordlist_words[word_index - 3];
                    shown[1] = wordlist_words[word_index - 2];
                    shown[2] = wordlist_words[word_index - 1];
                } else {
                    shown[0] = wordlist_words[word_index - 2];
                    shown[1] = wordlist_words[word_index - 1];
                    shown[2] = word;
                }
                const bool show_ellipsis = (word_index > 3) || (word_index == 3 && char_index > 0);
                const char* prefix = show_ellipsis ? "... " : "";
                const int ret = snprintf(buf, sizeof(buf), "%s%s %s %s", prefix, shown[0], shown[1], shown[2]);
                JADE_ASSERT(ret >= 0 && ret < sizeof(buf));
                gui_update_text(ui->textbox, buf);
                SENSITIVE_POP(buf);
            }
            gui_set_current_activity(ui->enter_word_activity);

            // Update which letters are active/available
            enable_relevant_chars(is_mnemonic, word, char_index, p_filter_words, num_filter_words,
                ui->enter_word_activity, ui->backspace, ui->enter, ui->keys, WORD_ENTRY_KEYS_LEN);

            int32_t ev_id = GUI_BUTTON_EVENT_NONE;
            gui_activity_wait_event(ui->enter_word_activity, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);
            selected_backspace = (ev_id == BTN_KEYBOARD_BACKSPACE);
            if (ev_id == BTN_KEYBOARD_ENTER) {
                result = WORDLIST_WORD_DONE;
                break;
            }
            if (!selected_backspace) {
                // Character/letter was clicked
                const char letter_selected = ev_id - BTN_KEYBOARD_ASCII_OFFSET;
                if (letter_selected >= 'A' && letter_selected <= 'Z') {
                    word[char_index] = safe_tolower(letter_selected);
                    word[++char_index] = '\0';
                }
            }
        }

        // Handle any backspace/delete option
        if (selected_backspace) {
            if (char_index > 0) {
                // Go back one character
                word[--char_index] = '\0';
            } else {
                result = WORDLIST_WORD_BACKSPACE;
                break;
            }
        }
    }

    SENSITIVE_POP(possible_word_list);
    SENSITIVE_POP(word);
    return result;
}

static wordlist_word_result_t select_resolved_word_number(const size_t word_index, const char* word,
    gui_activity_t* choose_word_activity, gui_view_node_t* label, gui_view_node_t* text_selection)
{
    JADE_ASSERT(word && choose_word_activity && label && text_selection);

    char confirm_word_title[16]; // sufficient
    const int ret
        = snprintf(confirm_word_title, sizeof(confirm_word_title), "Confirm word %u", (unsigned int)(word_index + 1));
    JADE_ASSERT(ret > 0 && ret < sizeof(confirm_word_title));
    gui_update_text(label, confirm_word_title);

    size_t selected = 0;
    while (true) {
        if (selected == 0) {
            gui_set_text_font(text_selection, GUI_DEFAULT_FONT);
            gui_update_text(text_selection, word);
        } else {
            gui_set_text_font(text_selection, DEJAVU24_FONT);
            gui_update_text(text_selection, "|");
        }

        gui_set_current_activity(choose_word_activity);

        int32_t ev_id = GUI_BUTTON_EVENT_NONE;
        gui_activity_wait_event(choose_word_activity, GUI_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);

        switch (ev_id) {
        case GUI_WHEEL_LEFT_EVENT:
        case GUI_WHEEL_RIGHT_EVENT:
            selected = (selected + 1) % 2;
            break;

        default:
            if (ev_id == gui_get_click_event()) {
                return selected == 0 ? WORDLIST_WORD_SELECTED : WORDLIST_WORD_BACKSPACE;
            }
            break;
        }
    }
}

// NOTE: only the English wordlist is supported.
static size_t get_wordlist_words(
    const wordlist_purpose_t purpose, const size_t nwords, char* output, const size_t output_len)
{
    // 'title' is optional (and will default if not provided)
    JADE_ASSERT(nwords <= MNEMONIC_MAXWORDS);
    JADE_ASSERT(output && output_len >= mnemonic_buffer_size(nwords)); // words plus trailing space

    // Only 12 and 24 word mnemonics are supported
    const bool is_mnemonic = (purpose == MNEMONIC_SIMPLE) || (purpose == MNEMONIC_ADVANCED);
    JADE_ASSERT(is_valid_mnemonic_length(nwords) || !is_mnemonic);

    const bool show_enter_btn = !is_mnemonic; // Don't show 'done' button when entering mnemonic words
    const char* select_word_title = purpose == WORDLIST_PASSPHRASE ? passphrase_title : "Recover Wallet";
    word_entry_ui_t ui = { 0 };
    make_word_entry_ui(&ui, show_enter_btn, select_word_title);

    JADE_ASSERT(ui.titletext);
    if (purpose == WORDLIST_PASSPHRASE) {
        // Fixed title for all words
        gui_update_text(ui.titletext, passphrase_title);
    }

    // For each word
    const char* wordlist_words[MNEMONIC_MAXWORDS] = { 0 };
    SENSITIVE_PUSH(wordlist_words, sizeof(wordlist_words));
    size_t word_index = 0;
    bool done_entering_words = false;
    while (word_index < nwords && !done_entering_words) {
        JADE_ASSERT(!wordlist_words[word_index]);

        // When in 'Advanced' mode, if this is the final mnemonic word, have the option to additionally
        // filter to valid final words - ie. ones where the checksum is correct for the mnemonic as a whole.
        const size_t* p_filter_words = NULL;
        size_t num_filter_words = 0;
        size_t final_words[MAX_NUM_FINAL_WORDS];
        SENSITIVE_PUSH(final_words, sizeof(final_words));
        bool random_first_selection_word = false;
        if (purpose == MNEMONIC_ADVANCED && word_index == nwords - 1
            && select_final_word_action() == FINAL_WORD_CALCULATE) {
            // Fetch valid final words to use as additional filter
            display_processing_message_activity();
            num_filter_words = calculate_valid_final_words(wordlist_words, word_index, nwords, final_words);
            p_filter_words = final_words;

            // When we select from the valid words, randomise the initially selected word
            random_first_selection_word = true;
        }

        // Reset default title for next word when entering mnemonic phrase
        if (is_mnemonic) {
            char enter_word_title[16];
            const int ret = snprintf(
                enter_word_title, sizeof(enter_word_title), "Insert word %u", (unsigned int)(word_index + 1));
            JADE_ASSERT(ret > 0 && ret < sizeof(enter_word_title));
            gui_update_text(ui.titletext, enter_word_title);
        }

        const char* wordlist_extracted = NULL;
        const wordlist_word_result_t word_rslt = select_wordlist_word(is_mnemonic, word_index, wordlist_words,
            p_filter_words, num_filter_words, random_first_selection_word, &ui, &wordlist_extracted);

        switch (word_rslt) {
        case WORDLIST_WORD_SELECTED:
            // Store the matched word in the selected words array
            JADE_ASSERT(wordlist_extracted && !wordlist_words[word_index]);
            wordlist_words[word_index++] = wordlist_extracted;
            break;

        case WORDLIST_WORD_DONE:
            done_entering_words = true;
            break;

        case WORDLIST_WORD_BACKSPACE:
            if (word_index > 0) {
                // Deleting when no characters entered for this word
                // Go back to previous word - this breaks out of the 'per character'
                // loop so we go back round the outer 'per word' loop.
                JADE_ASSERT(!wordlist_words[word_index]);
                --word_index;

                // NULL the cached previous word, as we start that one from scratch
                JADE_ASSERT(wordlist_words[word_index]);
                wordlist_words[word_index] = NULL;
            } else {
                // Backspace at start of first word -
                // - if entering a mnemonic, abandon mnemonic entry back to previous screen
                // - if not entering a mnemonic, ignore this button at this time - user can
                //   use 'enter' button to select empty string / no words.
                JADE_ASSERT(!wordlist_words[word_index]);
                if (is_mnemonic) {
                    SENSITIVE_POP(final_words);
                    SENSITIVE_POP(wordlist_words);
                    return 0; // no words entered
                }
            }
            break;
        }

        SENSITIVE_POP(final_words);
    } // cycle on words

    // If entering mnemonic should have 'nwords' word indices in 'wordlist_words'
    const size_t words_entered = word_index;
    JADE_ASSERT(words_entered == nwords || !is_mnemonic);

    // Convert array of wally wordlist strings to a single string
    write_wordlist_words(wordlist_words, words_entered, output, output_len);
    SENSITIVE_POP(wordlist_words);
    return words_entered;
}

static void clear_word_number_restore_ui(
    digit_entry_t* digit_entry, word_entry_ui_t* calc_ui, gui_view_node_t* number_text_selection)
{
    JADE_ASSERT(digit_entry && calc_ui && calc_ui->textbox && calc_ui->text_selection && number_text_selection);

    reset_digit_entry(digit_entry, "Word Number");
    gui_update_text(calc_ui->textbox, "");
    gui_update_text(calc_ui->text_selection, "");
    gui_update_text(number_text_selection, "");
}

static size_t get_word_number_words(
    const size_t nwords, const bool advanced_mode, char* output, const size_t output_len)
{
    JADE_ASSERT(is_valid_mnemonic_length(nwords));
    JADE_ASSERT(output && output_len >= mnemonic_buffer_size(nwords));

    digit_entry_t digit_entry = { .entry_type = DIGIT_ENTRY_WORD_NUMBER,
        .initial_state = RANDOM,
        .digits_shown = true,
        .max_digits = DIGIT_ENTRY_WORD_NUMBER_SIZE,
        .max_value = BIP39_WORDLIST_LEN };
    make_digit_entry_activity(&digit_entry, "Word Number", NULL);
    JADE_ASSERT(digit_entry.activity);
    SENSITIVE_PUSH(&digit_entry, sizeof(digit_entry));

    word_entry_ui_t calc_ui = { 0 };
    make_word_entry_ui(&calc_ui, false, "Recover Wallet");

    gui_view_node_t* number_text_selection = NULL;
    gui_view_node_t* number_label = NULL;
    gui_activity_t* const number_choose_word_activity
        = make_carousel_activity("Recover Wallet", &number_label, &number_text_selection);

    const char* wordlist_words[MNEMONIC_MAXWORDS] = { 0 };
    SENSITIVE_PUSH(wordlist_words, sizeof(wordlist_words));
    size_t word_index = 0;
    while (word_index < nwords) {
        JADE_ASSERT(!wordlist_words[word_index]);

        char title[24];
        const int ret
            = snprintf(title, sizeof(title), "Word %u/%u", (unsigned int)(word_index + 1), (unsigned int)nwords);
        JADE_ASSERT(ret > 0 && ret < sizeof(title));

        const char* word = NULL;
        bool word_selected = false;
        if (advanced_mode && word_index == nwords - 1 && select_final_word_action() == FINAL_WORD_CALCULATE) {
            size_t final_words[MAX_NUM_FINAL_WORDS];
            SENSITIVE_PUSH(final_words, sizeof(final_words));
            // Fetch valid final words to use as additional filter
            display_processing_message_activity();
            const size_t num_filter_words
                = calculate_valid_final_words(wordlist_words, word_index, nwords, final_words);

            char enter_word_title[16];
            const int ret = snprintf(
                enter_word_title, sizeof(enter_word_title), "Insert word %u", (unsigned int)(word_index + 1));
            JADE_ASSERT(ret > 0 && ret < sizeof(enter_word_title));
            gui_update_text(calc_ui.titletext, enter_word_title);

            const wordlist_word_result_t word_rslt = select_wordlist_word(
                true, word_index, wordlist_words, final_words, num_filter_words, true, &calc_ui, &word);
            if (word_rslt == WORDLIST_WORD_BACKSPACE) {
                // Go back to the previous accepted word so it can be replaced.
                wordlist_words[--word_index] = NULL;
            } else {
                JADE_ASSERT(word_rslt == WORDLIST_WORD_SELECTED && word);
                word_selected = true;
            }
            SENSITIVE_POP(final_words);
        }

        if (!word) {
            reset_digit_entry(&digit_entry, title);
            gui_set_current_activity(digit_entry.activity);
            if (!run_digit_entry_loop(&digit_entry)) {
                if (word_index == 0) {
                    clear_word_number_restore_ui(&digit_entry, &calc_ui, number_text_selection);
                    word_index = 0;
                    goto cleanup;
                }

                // Go back to the previous accepted word so it can be replaced.
                wordlist_words[--word_index] = NULL;
                continue;
            }

            const uint32_t word_number = get_entry_as_number(&digit_entry);
            if (word_number == 0 || word_number > BIP39_WORDLIST_LEN) {
                await_error("Invalid word number");
                continue;
            }

            word = bip39_get_word_by_index(NULL, word_number - 1);
        }
        JADE_ASSERT(word);

        if (!word_selected) {
            const wordlist_word_result_t word_rslt = select_resolved_word_number(
                word_index, word, number_choose_word_activity, number_label, number_text_selection);
            if (word_rslt == WORDLIST_WORD_BACKSPACE) {
                continue;
            }
            JADE_ASSERT(word_rslt == WORDLIST_WORD_SELECTED);
        }

        wordlist_words[word_index++] = word;
    }

    write_wordlist_words(wordlist_words, nwords, output, output_len);
    clear_word_number_restore_ui(&digit_entry, &calc_ui, number_text_selection);
cleanup:
    SENSITIVE_POP(wordlist_words);
    SENSITIVE_POP(&digit_entry);
    return word_index;
}

typedef enum { RECOVERY_WORDS, RECOVERY_WORD_NUMBERS } recovery_method_t;

// NOTE: only the English wordlist is supported.
static bool mnemonic_recover(const size_t nwords, const bool advanced_mode, const recovery_method_t recovery_method,
    char* mnemonic, const size_t mnemonic_len)
{
    // Support 12-word and 24-word mnemonics only
    JADE_ASSERT(is_valid_mnemonic_length(nwords));
    JADE_ASSERT(recovery_method == RECOVERY_WORDS || recovery_method == RECOVERY_WORD_NUMBERS);
    JADE_ASSERT(mnemonic && mnemonic_len == MNEMONIC_BUFLEN);

    size_t words_entered;
    if (recovery_method == RECOVERY_WORD_NUMBERS) {
        words_entered = get_word_number_words(nwords, advanced_mode, mnemonic, mnemonic_len);
    } else {
        const wordlist_purpose_t purpose = advanced_mode ? MNEMONIC_ADVANCED : MNEMONIC_SIMPLE;
        words_entered = get_wordlist_words(purpose, nwords, mnemonic, mnemonic_len);
    }

    if (!words_entered) {
        // Mnemonic entry abandoned
        return false;
    }

    if (words_entered != nwords || bip39_mnemonic_validate(NULL, mnemonic) != WALLY_OK) {
        // Invalid mnemonic entered
        if (recovery_method == RECOVERY_WORD_NUMBERS) {
            JADE_LOGW("Invalid mnemonic entered using word numbers");
        } else {
            JADE_LOGW("Invalid mnemonic entered");
        }
        await_error("Invalid recovery phrase");
        return false;
    }

    return true;
}

// Take a nul terminated string of space-separated mnemonic-word prefixes, and populate a string of
// space-separated full mnemonic words (also nul terminated).
// Returns true if it works!  Returns false if any of the prefixes are not a prefix for exactly one
// valid mnemonic word, or if the expanded string is too large for the provided buffer.
// NOTE: There are a load of three-letter words in the bip39 list that are a) valid words in their
// own right, and also b) prefixes to other words.
// eg: bar, barely, bargain, barrel; pen, penalty, pencil; ski, skill, skin, skirt
// In this case we allow/prefer an exact match even when the word is an prefix of other words.
// NOTE: only the English wordlist is supported.
static bool expand_words(const uint8_t* bytes, const size_t bytes_len, char* buf, const size_t buf_len, size_t* written)
{
    JADE_ASSERT(bytes && buf && buf_len);
    JADE_INIT_OUT_SIZE(written);

    JADE_ASSERT(bytes[bytes_len] == '\0');

    size_t write_pos = 0;
    const char* read_ptr = (const char*)bytes;
    const char* end_ptr = read_ptr;

    // Must be a string of printable characters
    if (!string_all((const char*)bytes, safe_isprint)) {
        return false;
    }

    while (*end_ptr != '\0' && write_pos < buf_len) {
        // Find the end of this word/prefix
        end_ptr = strchr(read_ptr, ' ');
        if (!end_ptr) {
            // Not found, point to end of string
            end_ptr = (const char*)bytes + bytes_len;
            JADE_ASSERT(*end_ptr == '\0');
        }
        JADE_ASSERT(end_ptr <= (const char*)bytes + bytes_len);

        // Lookup prefix in the default (English) wordlist, ensuring exactly one match
        size_t possible_match = 0;
        bool exact_match = false;
        const size_t nmatches = valid_words(read_ptr, (end_ptr - read_ptr), NULL, 0, &possible_match, 1, &exact_match);
        if (nmatches != 1 && !exact_match) {
            JADE_LOGW("%d matches for prefix: %.*s", nmatches, (end_ptr - read_ptr), read_ptr);
            return false;
        }

        const char* wordlist_extracted = bip39_get_word_by_index(NULL, possible_match);
        JADE_ASSERT(wordlist_extracted);
        const size_t word_len = strlen(wordlist_extracted);
        if (write_pos + word_len >= buf_len) {
            JADE_LOGW("Expanded mnemonic too long");
            return false;
        }

        // Copy the expanded word into the output buffer
        memcpy(buf + write_pos, wordlist_extracted, word_len);
        write_pos += word_len;

        // Copy space separator or nul terminator
        JADE_ASSERT(*end_ptr == ' ' || *end_ptr == '\0');
        buf[write_pos++] = *end_ptr;

        // Update read pointer to be after the whitespace
        read_ptr = end_ptr + 1;
    }

    // Return true if we have successfully consumed all input and
    // expanded at least one word
    JADE_ASSERT(write_pos <= buf_len);
    *written = write_pos;
    return write_pos != 0 && *end_ptr == '\0';
}

// Expand a string of mnemonic words/word-prefixes into a valid, full mnemonic
// Used (in debug builds) to set up wallets from the host for testing.
// NOTE: not 'static' here as also called from debug/test code.
bool expand_and_validate_mnemonic(
    const uint8_t* bytes, const size_t bytes_len, char* buf, const size_t buf_len, size_t* written)
{
    JADE_ASSERT(bytes && buf && buf_len >= MNEMONIC_BUFLEN);
    JADE_INIT_OUT_SIZE(written);

    JADE_ASSERT(bytes[bytes_len] == '\0');

    return expand_words(bytes, bytes_len, buf, buf_len, written) && *written && *written <= buf_len
        && buf[*written - 1] == '\0' && bip39_mnemonic_validate(NULL, buf) == WALLY_OK;
}

static void get_freetext_passphrase(const char* title, char* passphrase, const size_t passphrase_len)
{
    JADE_ASSERT(passphrase && passphrase_len);
    passphrase[0] = '\0';

    // We will need this activity later when confirming
    gui_view_node_t* text_to_confirm = NULL;
    gui_activity_t* const confirm_passphrase_activity = make_confirm_passphrase_activity(passphrase, &text_to_confirm);
    int32_t ev_id;

    // For passphrase we want all 4 keyboards
    keyboard_entry_t kb_entry = { .max_allowed_len = passphrase_len - 1 };
    kb_entry.keyboards[0] = KB_LOWER_CASE_CHARS;
    kb_entry.keyboards[1] = KB_UPPER_CASE_CHARS;
    kb_entry.keyboards[2] = KB_NUMBERS_SYMBOLS;
    kb_entry.keyboards[3] = KB_REMAINING_SYMBOLS;
    kb_entry.num_kbs = 4;

    make_keyboard_entry_activity(&kb_entry, title);
    JADE_ASSERT(kb_entry.activity);

    SENSITIVE_PUSH(kb_entry.strdata, sizeof(kb_entry.strdata));
    bool is_confirmed = false;
    while (!is_confirmed) {
        // Run the keyboard entry loop to get a typed passphrase
        run_keyboard_entry_loop(&kb_entry);

        // Ask user to confirm passphrase
        gui_update_text(text_to_confirm, kb_entry.len > 0 ? kb_entry.strdata : "<no passphrase>");
        gui_set_current_activity(confirm_passphrase_activity);
        gui_activity_wait_event(confirm_passphrase_activity, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0);
        is_confirmed = (ev_id == BTN_YES);
    }

    JADE_ASSERT(kb_entry.len < passphrase_len);
    strcpy(passphrase, kb_entry.strdata);
    SENSITIVE_POP(kb_entry.strdata);
}

// Ask for a passphrase, as the settings choose to enter it (words from the wordlist, or free text)
static void ask_passphrase(const char* title, char* passphrase, const size_t passphrase_len)
{
    if (keychain_get_passphrase_type() == PASSPHRASE_WORDLIST) {
        // Passphrase made up only of bip39 wordlist words
        passphrase_title = title;
        const size_t nwords
            = get_wordlist_words(WORDLIST_PASSPHRASE, WORDLIST_PASSPHRASE_MAX_WORDS, passphrase, passphrase_len);
        passphrase_title = "Enter Passphrase";
        JADE_LOGI("%u wordlist words used for passphrase", (unsigned int)nwords);
    } else {
        // Free-text passphrase
        get_freetext_passphrase(title, passphrase, passphrase_len);
    }
}

void get_passphrase(char* passphrase, const size_t passphrase_len)
{
    JADE_ASSERT(passphrase && passphrase_len);
    passphrase[0] = '\0';

    if (keychain_get_passphrase_freq() == PASSPHRASE_NEVER) {
        // Auto apply the empty passphrase - return empty immediately
        return;
    }

#ifdef CONFIG_LIBJADE
    // the emulator cannot type: slot 1's passphrase is a fixed one (see keyset_get_passphrase)
    keyset_get_passphrase(1, "Enter Passphrase", passphrase, passphrase_len);
#else
    ask_passphrase("Enter Passphrase", passphrase, passphrase_len);
#endif
}

// The passphrase of one seed of a key set, asked for under 'title' ("Passphrase 2/3", "Old seed 2").  The emulator has
// no way to type, so there it is the fixed "pass<slot>", for the seed in that slot whichever seed it is.
void keyset_get_passphrase(const uint8_t slot, const char* title, char* passphrase, const size_t passphrase_len)
{
    JADE_ASSERT(title && passphrase && passphrase_len);
#ifdef CONFIG_LIBJADE
    const int ret = snprintf(passphrase, passphrase_len, "pass%u", (unsigned)slot);
    JADE_ASSERT(ret > 0 && (size_t)ret < passphrase_len);
#else
    (void)slot;
    ask_passphrase(title, passphrase, passphrase_len);
#endif
}

// Make the keychain from a mnemonic and a passphrase
static bool derive_keychain_with(const bool temporary_restore, const char* mnemonic, const char* passphrase)
{
    keychain_t keydata = { 0 };
    SENSITIVE_PUSH(&keydata, sizeof(keydata));

    display_processing_message_activity();

    // If the mnemonic is valid derive temporary keychain from it.
    // Otherwise break/return here.
    const bool wallet_created = keychain_derive_from_mnemonic(mnemonic, passphrase, &keydata);

    if (!wallet_created) {
        JADE_LOGE("Failed to derive wallet");
    } else {
        // All good - push temporary into main in-memory keychain
        // and remove the restriction on network-types.
        keychain_set(&keydata, SOURCE_NONE, temporary_restore);
        keychain_clear_network_type_restriction();
    }
    SENSITIVE_POP(&keydata);
    return wallet_created;
}

bool derive_keychain(const bool temporary_restore, const char* mnemonic)
{
    JADE_ASSERT(mnemonic);
    // NOTE: mnemonic should be valid at this point for best UX

    // Get any passphrase, if relevant
    char passphrase[PASSPHRASE_MAX_LEN + 1]; // max chars plus '\0'
    SENSITIVE_PUSH(passphrase, sizeof(passphrase));
    passphrase[0] = '\0';

    get_passphrase(passphrase, sizeof(passphrase));
    const size_t passphrase_len = strnlen(passphrase, sizeof(passphrase));
    JADE_ASSERT(passphrase_len < sizeof(passphrase));

    const bool wallet_created = derive_keychain_with(temporary_restore, mnemonic, passphrase);
    SENSITIVE_POP(passphrase);
    return wallet_created;
}

// Key-set setup (keyset_setup.c): the 12 words of one seed, new (shown and confirmed) or entered.  The emulator has
// no way to read words off its display or to type them, so there both give fixed words of the seed's 'index'.
#ifdef CONFIG_LIBJADE
static bool keyset_fixed_words(const uint8_t index, char* mnemonic, const size_t len)
{
    uint8_t entropy[BIP39_ENTROPY_LEN_128];
    for (size_t i = 0; i < sizeof(entropy); ++i) {
        entropy[i] = (uint8_t)(index * 17 + i + 1);
    }
    char* words = NULL;
    JADE_WALLY_VERIFY(bip39_mnemonic_from_bytes(NULL, entropy, sizeof(entropy), &words));
    JADE_ASSERT(strlen(words) < len);
    strcpy(mnemonic, words);
    JADE_WALLY_VERIFY(wally_free_string(words));
    return true;
}
#endif

bool keyset_new_words(const uint8_t index, char* mnemonic, const size_t len)
{
#ifdef CONFIG_LIBJADE
    return keyset_fixed_words(index, mnemonic, len);
#else
    return mnemonic_new(12, mnemonic, len);
#endif
}

bool keyset_enter_words(const uint8_t index, char* mnemonic, const size_t len)
{
#ifdef CONFIG_LIBJADE
    return keyset_fixed_words(index, mnemonic, len);
#else
    return mnemonic_recover(12, false, RECOVERY_WORDS, mnemonic, len);
#endif
}

void initialise_with_mnemonic(const bool temporary_restore)
{
    // At this point we should not have any keys in-memory
    JADE_ASSERT(!keychain_get());

    // We only allow setting new keys when encrypted keys are persisted if
    // we are doing a temporary restore.
    JADE_ASSERT(temporary_restore || !keychain_has_pin());

    char mnemonic[MNEMONIC_BUFLEN]; // buffer should be large enough for any mnemonic
    SENSITIVE_PUSH(mnemonic, sizeof(mnemonic));

    // NOTE: temporary wallets default to 'advanced mode'
    bool advanced_mode = temporary_restore;
    bool key_set = false;
    gui_activity_t* act = NULL;
    // Initial welcome screen, or straight to 'recovery' screen if doing temporary restore
    if (temporary_restore) {
        act = make_restore_mnemonic_activity(temporary_restore);
    } else {
        const char* message[] = { "Welcome to", "Allodial Key" };
        if (await_continueback_activity(NULL, message, 2, true)) {
            // One seed, or a key set of several: with a set the seeds are gathered here, the words of the first
            // are the 'mnemonic', and the others are held until the keychain is made (keyset_apply)
            bool single = true;
            if (!keyset_gather(mnemonic, sizeof(mnemonic), &single)) {
                goto cleanup;
            }
            key_set = !single;
            act = make_mnemonic_setup_type_activity();
        } else {
            // User decided against it
            goto cleanup;
        }
    }

    bool got_mnemonic = key_set;
    while (!got_mnemonic) {
        gui_set_current_activity_ex(act, true);

        const int32_t ev_id = gui_activity_wait_button(act, BTN_EVENT_TIMEOUT);
        switch (ev_id) {
        case BTN_EVENT_TIMEOUT:
#ifdef CONFIG_DEBUG_UNATTENDED_CI
            // In a debug unattended ci build, use hardcoded mnemonic after a short delay
            strcpy(mnemonic,
                "fish inner face ginger orchard permit useful method fence kidney chuckle party favorite sunset "
                "draw "
                "limb "
                "science crane oval letter slot invite sadness banana");
            got_mnemonic = true;
            break;
#else
            continue;
#endif
        case BTN_MNEMONIC_EXIT:
            // Abandon setting up mnemonic altogether
            goto cleanup;

        // Change screens and continue to await button events
        case BTN_MNEMONIC_TYPE:
            advanced_mode = false;
            act = make_mnemonic_setup_type_activity();
            continue;

        case BTN_MNEMONIC_ADVANCED:
            const char* message[] = { "Technical features", "will be presented.", "Proceed with caution." };
            advanced_mode = await_continueback_activity("Advanced Setup", message, 3, true);
            if (advanced_mode) {
                act = make_mnemonic_setup_method_activity(advanced_mode);
            } else {
                act = make_mnemonic_setup_type_activity();
            }
            continue;

        case BTN_MNEMONIC_METHOD:
            act = make_mnemonic_setup_method_activity(advanced_mode);
            continue;

        case BTN_NEW_MNEMONIC:
            act = make_new_mnemonic_activity();
            continue;

        case BTN_RESTORE_MNEMONIC:
            act = make_restore_mnemonic_activity(temporary_restore);
            continue;

        // Await user mnemonic entry/confirmation
        case BTN_NEW_MNEMONIC_12:
            got_mnemonic = mnemonic_new(12, mnemonic, sizeof(mnemonic));
            break;

        case BTN_NEW_MNEMONIC_24:
            got_mnemonic = mnemonic_new(24, mnemonic, sizeof(mnemonic));
            break;

        case BTN_RESTORE_MNEMONIC_12:
            if (advanced_mode) {
                act = make_restore_mnemonic_method_activity(12);
                continue;
            }
            got_mnemonic = mnemonic_recover(12, advanced_mode, RECOVERY_WORDS, mnemonic, sizeof(mnemonic));
            break;

        case BTN_RESTORE_MNEMONIC_24:
            if (advanced_mode) {
                act = make_restore_mnemonic_method_activity(24);
                continue;
            }
            got_mnemonic = mnemonic_recover(24, advanced_mode, RECOVERY_WORDS, mnemonic, sizeof(mnemonic));
            break;

        case BTN_RESTORE_MNEMONIC_WORDS_12:
            got_mnemonic = mnemonic_recover(12, advanced_mode, RECOVERY_WORDS, mnemonic, sizeof(mnemonic));
            break;

        case BTN_RESTORE_MNEMONIC_WORDS_24:
            got_mnemonic = mnemonic_recover(24, advanced_mode, RECOVERY_WORDS, mnemonic, sizeof(mnemonic));
            break;

        case BTN_RESTORE_MNEMONIC_WORD_NUMBERS_12:
            got_mnemonic = mnemonic_recover(12, advanced_mode, RECOVERY_WORD_NUMBERS, mnemonic, sizeof(mnemonic));
            break;

        case BTN_RESTORE_MNEMONIC_WORD_NUMBERS_24:
            got_mnemonic = mnemonic_recover(24, advanced_mode, RECOVERY_WORD_NUMBERS, mnemonic, sizeof(mnemonic));
            break;

        default:
            // Unknown event, ignore
            continue;
        }
    }

    // Mnemonic should be populated and *valid* at this point
    // a. newly created mnemonics should always be valid
    // b. manual restore methods include explicit validation
    if (bip39_mnemonic_validate(NULL, mnemonic) != WALLY_OK) {
        JADE_LOGE("Invalid mnemonic unexpected");
        await_error("Invalid recovery phrase");
        goto cleanup;
    }

    // (a key set has its passphrases already, slot 1's among them)
    if (!(key_set ? derive_keychain_with(temporary_restore, mnemonic, keyset_first_passphrase())
                  : derive_keychain(temporary_restore, mnemonic))) {
        // Error making wallet...
        JADE_LOGE("Failed to derive keychain from valid mnemonic");
        await_error("Failed to create wallet");
        goto cleanup;
    }

    if (key_set && !keyset_apply()) {
        goto cleanup;
    }

    if (!temporary_restore && !(key_set && keyset_first_kept())) {
        // We need to cache the root mnemonic entropy as it is this that we will persist
        // encrypted to local flash (requiring a passphrase to derive the wallet master key).
        // (A passphrase kept on the device is not in it: the keychain itself is stored.)
        keychain_cache_mnemonic_entropy(mnemonic);
    }

cleanup:
    keyset_discard();
    SENSITIVE_POP(mnemonic);
}
#endif // AMALGAMATED_BUILD
