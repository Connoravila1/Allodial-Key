#ifndef HOLDER_H_
#define HOLDER_H_

#include "../process.h"
#include "../storage.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HOLDER_ID_LEN 16
#define HOLDER_SECRET_LEN 32
#define HOLDER_TAG_LEN 32

// The second factor for unlocking: a long random secret kept by one of the
// user's own computers (a "holder"), combined here with the PIN.  Up to
// HOLDERS_MAX holders (say a computer and a phone) can each unlock the wallet.
//
// The keychain is stored under a random wallet key K.  Each holder's record
// keeps K wrapped under a key made from the PIN and that holder's secret.
// Nothing else is kept on the device: the secrets are never stored here, only
// a tag to tell whether a secret is the right one.  See holder.c.

// What an unlock finds out about the holder that answered
typedef struct {
    uint8_t id[HOLDER_ID_LEN];
    uint8_t secret[HOLDER_SECRET_LEN];
    uint8_t aeskey[32]; // from the PIN and the secret
    uint8_t wrap[HOLDER_WRAP_LEN]; // K, wrapped under aeskey
} holder_unlock_t;

// Unlock: offer the host the recorded ids, take the id and secret it answers with
// and derive the key that unwraps the wallet key.  A wrong id or secret is refused
// here, before the keychain is touched, so it never costs a PIN attempt.
// Replies to the message itself on failure; silent if the host cancelled.
bool holder_get(jade_process_t* process, const uint8_t* pin, size_t pin_len, holder_unlock_t* out);

// New holder: make an id and secret and hand them to the host.  True only once the
// host confirms it has stored them; nothing is recorded here.
bool holder_new(jade_process_t* process, uint8_t* id, uint8_t* secret);

void holder_derive_aeskey(const uint8_t* pin, size_t pin_len, const uint8_t* id, const uint8_t* secret,
    uint8_t* aeskey, size_t aes_len);

// A record (HOLDER_RECORD_LEN) for this holder and PIN; needs the wallet key in memory
bool holder_make_record(
    const uint8_t* id, const uint8_t* secret, const uint8_t* pin, size_t pin_len, uint8_t* record);

// Replace all the records with this one / add this one (false if HOLDERS_MAX or the id is held)
bool holder_save_only(const uint8_t* record);
bool holder_append(const uint8_t* record);
size_t holder_count(void);

#endif /* HOLDER_H_ */
