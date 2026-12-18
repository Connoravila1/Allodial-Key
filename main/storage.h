#ifndef STORAGE_H_
#define STORAGE_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include <nvs.h>

#include "jade_assert.h"
#include "utils/network.h"

#define GUI_FLAGS_THEMES_MASK 0x7
#define GUI_FLAGS_CAMERA_ROTATED 0x20
#define GUI_FLAGS_FLIP_ORIENTATION 0x40
#define GUI_FLAGS_USE_WHEEL_CLICK 0x80

#define KEY_FLAGS_AUTO_DEFAULT_PASSPHRASE 0x1
#define KEY_FLAGS_USER_TO_ENTER_PASSPHRASE 0x2
#define KEY_FLAGS_WORDLIST_PASSPHRASE 0x4

// A holder record: id (16 bytes), tag (32), and the wallet key wrapped under the
// holder's key (96: iv and padded ciphertext 64, hmac 32).  Up to HOLDERS_MAX are
// stored, back to back, as one blob.
#define HOLDER_WRAP_LEN 96
#define HOLDER_RECORD_LEN (16 + 32 + HOLDER_WRAP_LEN)
#define HOLDERS_MAX 4

WARN_UNUSED_RESULT bool storage_init(void);
bool storage_erase(void);
bool storage_get_stats(size_t* entries_used, size_t* entries_free);
bool storage_key_name_valid(const char* name);
void storage_key_name_make_valid(char* name);

bool storage_set_encrypted_blob(const uint8_t* encrypted, size_t encrypted_len);
bool storage_get_encrypted_blob(uint8_t* encrypted, size_t encrypted_len, size_t* written);
bool storage_decrement_counter(void);
bool storage_restore_counter(void);
uint8_t storage_get_counter(void);
bool storage_erase_encrypted_blob(void);
// The seeds of slots 2 and up of a key set (see keychain.h), encrypted as the blob above
bool storage_set_seeds_blob(const uint8_t* encrypted, size_t encrypted_len);
bool storage_get_seeds_blob(uint8_t* encrypted, size_t encrypted_len, size_t* written);
bool storage_erase_seeds_blob(void);

bool storage_set_key_flags(uint8_t flags);
uint8_t storage_get_key_flags(void);

bool storage_set_wallet_erase_pin(const uint8_t* pin, size_t pin_len);
bool storage_get_wallet_erase_pin(uint8_t* pin, size_t pin_len);
bool storage_erase_wallet_erase_pin(void);

bool storage_set_holders(const uint8_t* records, size_t len);
bool storage_get_holders(uint8_t* records, size_t records_len, size_t* written);
bool storage_erase_holders(void);

bool storage_set_network_type_restriction(network_type_t networktype);
network_type_t storage_get_network_type_restriction(void);

bool storage_set_idle_timeout(uint16_t timeout);
uint16_t storage_get_idle_timeout(void);

bool storage_set_brightness(uint8_t brightness);
uint8_t storage_get_brightness(void);

bool storage_set_gui_flags(uint8_t color);
uint8_t storage_get_gui_flags(void);


#endif /* STORAGE_H_ */
