#ifndef AIRGAP_H_
#define AIRGAP_H_

#include <sdkconfig.h>

#ifdef CONFIG_HAS_CAMERA

#include <stdbool.h>
#include <stddef.h>

// The air-gap transport: the same CBOR RPC messages as over USB and Bluetooth,
// carried by animated QR codes (BC-UR type 'authority-rpc') in both directions,
// scanned with the camera and shown on the screen.  Each message is one UR
// payload, byte for byte what would go over serial.  See docs/PROTOCOL.md.

// Whether a method may be called over the air-gap source: auth_user, the
// 'authority_*' messages (which include the holder answers and the add, remove
// and list holder requests), get_version_info and the holder exchange's cancel.
// Everything else - every debug_* method included - is refused.
bool airgap_method_allowed(const char* method, size_t method_len);

// Start the scan/show loop (a task): the user chose "Air gap (QR)"
void airgap_start(void);

// Whether the loop is running: while it is, it owns the screen
bool airgap_session_active(void);

// The main task calls this when it has finished handling a message from the QR source
void airgap_message_done(void);

#endif // CONFIG_HAS_CAMERA
#endif /* AIRGAP_H_ */
