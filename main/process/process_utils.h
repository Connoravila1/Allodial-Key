#ifndef PROCESS_UTILS_H_
#define PROCESS_UTILS_H_

#include <stdint.h>

#include "../jade_assert.h"
#include "../keychain.h"
#include "../process.h"
#include "../utils/cbor_rpc.h"
#include "../utils/network.h"

#ifdef CONFIG_DEBUG_UNATTENDED_CI
#define DEBUG_CI_DEFAULT_PIN 12345
#endif

#define MAX_REQUEST_URLS 2

#define CLIENT_REQUEST_TYPE_HTTP "http_request"

typedef struct {
    const char* urls[MAX_REQUEST_URLS];
    const char* request_type;
    const char* certificate;
    const char* method;
    const char* accept;
    union {
        const char* strdata;
        const uint8_t* rawdata;
    };
    const char* on_reply;
    size_t rawdata_len; // zero implies may be char data
    uint8_t num_urls;
} client_data_request_t;

#define HAS_NO_CURRENT_MESSAGE(process)                                                                                \
    (process && !process->ctx.cbor && !process->ctx.cbor_len && process->ctx.source == SOURCE_NONE)

#define HAS_CURRENT_MESSAGE(process)                                                                                   \
    (process && process->ctx.cbor && process->ctx.cbor_len && process->ctx.source != SOURCE_NONE)

#define IS_CURRENT_MESSAGE(process, method)                                                                            \
    (process && process->ctx.cbor && process->ctx.cbor_len && process->ctx.source != SOURCE_NONE                       \
        && rpc_request_valid(&process->ctx.value) && rpc_is_method(&process->ctx.value, method))

#define ASSERT_NO_CURRENT_MESSAGE(process) JADE_ASSERT(HAS_NO_CURRENT_MESSAGE(process))
#define ASSERT_HAS_CURRENT_MESSAGE(process) JADE_ASSERT(HAS_CURRENT_MESSAGE(process))
#define ASSERT_CURRENT_MESSAGE(process, method) JADE_ASSERT(IS_CURRENT_MESSAGE(process, method))

// Get the parameters for the current process message.
// Declares 'params' to hold them, assumes a 'cleanup' label exists.
#define GET_MSG_PARAMS(process)                                                                                        \
    CborValue params;                                                                                                  \
    const CborError _cberr = cbor_value_map_find_value(&process->ctx.value, CBOR_RPC_TAG_PARAMS, &params);             \
    if (_cberr != CborNoError || !cbor_value_is_valid(&params) || cbor_value_get_type(&params) == CborInvalidType      \
        || !cbor_value_is_map(&params)) {                                                                              \
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Expecting parameters map");                     \
        goto cleanup;                                                                                                  \
    }

bool jade_process_check_network(jade_process_t* process, CborValue* params, network_t* network_id);

// Ensure the rpc "network" parameter is valid and consistent with prior use.
// Declares 'network_id' variable and initializes it.
// Assumes GET_MSG_PARAMS() was used previously in the same scope.
#define CHECK_NETWORK_CONSISTENT(process)                                                                              \
    network_t network_id;                                                                                              \
    if (!jade_process_check_network(process, &params, &network_id)) {                                                  \
        goto cleanup;                                                                                                  \
    }

// Do we have a keychain, and does its userdata indicate the same 'source'
// as the current message ?
// This is to check that we only handle messages from the same source (serial or ble)
// as initially unlocked the key material.
#define KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process)                                                                   \
    (keychain_get() && keychain_get_userdata() == (uint8_t)process->ctx.source)

// Do we have a keychain associated with a different 'source' than the
// current message?
#define KEYCHAIN_UNLOCKED_BY_OTHER_MESSAGE_SOURCE(process)                                                             \
    (keychain_get() && keychain_get_userdata() != SOURCE_NONE                                                          \
        && keychain_get_userdata() != (uint8_t)process->ctx.source)

#define ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process) JADE_ASSERT(KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process))

// Common parameter extraction/handling
int params_set_epoch_time(CborValue* params, const char** errmsg);

// A message reply which is actually a request for more data from the client
// 'ctx' should be a 'client_data_request_t' struct as above
void client_data_request_reply(const void* ctx, CborEncoder* container);

#endif /* PROCESS_UTILS_H_ */
