#ifndef HOLDER_H_
#define HOLDER_H_

#include "../process.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HOLDER_ID_LEN 16
#define HOLDER_SECRET_LEN 32
#define HOLDER_TAG_LEN 32

// The second factor for unlocking: a long random secret kept by the user's
// own computer (the "holder"), combined here with the PIN.  Nothing is kept
// on the device but the holder's id and a tag that tells whether a secret is
// the right one; the secret itself is never stored here.  See holder.c.

// Unlock: ask the host for the holder's secret and derive the key that
// decrypts the wallet.  A wrong or missing secret is refused here, before
// the keychain is touched, so it never costs a PIN attempt.
// Replies to the message itself on failure; silent if the host cancelled.
bool holder_get(
    jade_process_t* process, const uint8_t* pin, const size_t pin_len, uint8_t* aeskey, const size_t aes_len);

// New PIN: make a new secret, hand it to the host, and only after the host
// confirms it has stored it, record the holder and derive the key.
bool holder_set(
    jade_process_t* process, const uint8_t* pin, const size_t pin_len, uint8_t* aeskey, const size_t aes_len);

#endif /* HOLDER_H_ */
