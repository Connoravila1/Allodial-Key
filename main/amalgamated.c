#ifdef AMALGAMATED_BUILD
#undef AMALGAMATED_BUILD

#include <stdlib.h>
void __wrap_abort(void);
#define abort __wrap_abort

#define BUILD_ELEMENTS 1
#define BUILD_MINIMAL 1
#ifndef CONFIG_LIBJADE
#define HAVE_MBEDTLS_SHA256_H
#define HAVE_MBEDTLS_SHA512_H
#endif
#define ECMULT_WINDOW_SIZE 8
#define ENABLE_MODULE_ECDH 1
#define ENABLE_MODULE_ECDSA_S2C 1
#define ENABLE_MODULE_EXTRAKEYS 1
#define ENABLE_MODULE_GENERATOR 1
#define ENABLE_MODULE_RANGEPROOF 1
#define ENABLE_MODULE_RECOVERY 1
#define ENABLE_MODULE_SCHNORRSIG 1
#define ENABLE_MODULE_SURJECTIONPROOF 1
#define ENABLE_MODULE_WHITELIST 1
#define HAVE_BUILTIN_POPCOUNT 1
#include "../components/libwally-core/upstream/src/amalgamation/combined.c"

#include "./aes.c"
#ifdef CONFIG_HAS_CAMERA
#include "./airgap.c"
#endif // CONFIG_HAS_CAMERA
#include "./authority_hashsig.c"
#include "./authority.c"
#include "./authority_message.c"
#include "./authority_pages.c"
#ifdef CONFIG_HAS_CAMERA
#include "./bcur.c"
#endif // CONFIG_HAS_CAMERA
#ifdef CONFIG_BT_ENABLED
#include "./ble/ble.c"
#endif // CONFIG_BT_ENABLED
#ifdef CONFIG_HAS_CAMERA
#include "./camera.c"
#endif // CONFIG_HAS_CAMERA
#include "./display.c"
#include "./display_hw.c"
#include "./fonts/DefaultFont.c"
#include "./fonts/DejaVuSans18.c"
#include "./fonts/DejaVuSans24.c"
#include "./fonts/Ubuntu16.c"
#include "./fonts/jade_symbols_16x16.c"
#include "./fonts/jade_symbols_16x32.c"
#include "./fonts/jade_symbols_24x24.c"
#include "./fonts/various_symbols.c"
#include "./gui.c"
#ifndef CONFIG_LIBJADE
#include "./idletimer.c"
#endif // CONFIG_LIBJADE
#ifdef ESP_PLATFORM
#include "./input.c"
#endif // ESP_PLATFORM
#include "./jade_abort.c"
#include "./keychain.c"
#ifdef ESP_PLATFORM
#include "./logging.c"
#endif // ESP_PLATFORM
#include "./main.c"
#include "./power.c"
#include "./process.c"
#include "./process/auth_user.c"
#include "./process/authority_rpc.c"
#include "./process/dashboard.c"
#include "./process/debug_clean.c"
#include "./process/debug_set_mnemonic.c"
#include "./process/holder.c"
#include "./process/keyset_setup.c"
#include "./process/mnemonic.c"
#include "./process/process_utils.c"
#ifdef CONFIG_ETH_USE_OPENETH
#include "./qemu/qemu_display.c"
#include "./qemu/qemu_tcp.c"
#endif // CONFIG_ETH_USE_OPENETH
#ifdef CONFIG_HAS_CAMERA
#include "./qrcode.c"
#include "./qrscan.c"
#endif // CONFIG_HAS_CAMERA
#ifndef CONFIG_LIBJADE
#include "./random.c"
#include "./selfcheck.c"
#endif // CONFIG_LIBJADE
#include "./sensitive.c"
#ifdef ESP_PLATFORM
#include "./serial.c"
#endif // ESP_PLATFORM
#ifndef CONFIG_LIBJADE
#include "./smoketest.c"
#endif // CONFIG_LIBJADE
#include "./storage.c"
#include "./ui/authority.c"
#include "./ui/ble_confirm.c"
#ifdef CONFIG_HAS_CAMERA
#include "./ui/camera.c"
#endif // CONFIG_HAS_CAMERA
#include "./ui/dashboard.c"
#include "./ui/dialogs.c"
#include "./ui/digit_entry.c"
#include "./ui/keyboard.c"
#include "./ui/keyset.c"
#include "./ui/mnemonic.c"
#ifdef CONFIG_HAS_CAMERA
#include "./ui/qrmode.c"
#endif // CONFIG_HAS_CAMERA
#include "./utils/cbor_rpc.c"
#include "./utils/event.c"
#include "./utils/network.c"
#include "./utils/wally_ext.c"
#include "./versioninfo.c"
#include "./wire.c"
#endif // AMALGAMATED_BUILD
