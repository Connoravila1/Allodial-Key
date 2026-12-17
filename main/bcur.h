#ifndef BCUR_H_
#define BCUR_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "display.h"
#include "jade_assert.h"

// The one BC-UR 'type' we use: its payload is one CBOR RPC message, byte for
// byte what would be sent over serial.
extern const char BCUR_TYPE_AUTHORITY_RPC[];

// Scan a QR code that may be a BC-UR code/fragment - ie. single-frame or animated/multi-frame.
// Returns true if a complete (ie. potentially multi-frame) bc-ur code is scanned, or if a single
// non-BC-UR frame is scanned successfully.
// If BC-UR, the complete scanned payload and its BC-UR 'type' are returned.
// If offset is non-zero, extra bytes are allocated and the result is offset.
// NOTE: output is expected to be a valid CBOR message, although this is not validated.
// If not BC-UR, the scanned payload is returned with a type of NULL.
// In either case the caller takes ownership, and must free the output data bytes and any type string.
// Returns false if scanning fails or is abandoned - in which case there is nothing to free.
WARN_UNUSED_RESULT bool bcur_scan_qr(const char* prompt_text, char** output_type, uint8_t** output, size_t* output_len,
    size_t offset, const char* help_url);

// Encodes the passed payload into a set of one or more BC-UR fragments with the given 'type'.
// These are then rendered as a set of QR codes of the passed version/size.
// NOTE: input is expected to be a valid CBOR message, although this is not validated
// Caller takes ownership of the icons returned.
void bcur_create_qr_icons(
    const uint8_t* payload, size_t len, const char* bcur_type, uint8_t qr_version, Icon** icons, size_t* num_icons);

// Whether a payload of the given length can be encoded at the given qr version
// without producing more fragments than a bc-ur decoder will accept.
// Callers must check this before bcur_create_qr_icons(), which asserts.
bool bcur_can_create_qr_icons(size_t len, const char* bcur_type, uint8_t qr_version);

#endif /* BCUR_H_ */
