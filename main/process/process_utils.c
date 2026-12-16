#ifndef AMALGAMATED_BUILD
#include "../jade_assert.h"
#include "../keychain.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../utils/util.h"

#include "process_utils.h"

#include <sys/time.h>

bool jade_process_check_network(jade_process_t* process, CborValue* params, network_t* network_id)
{
    JADE_ASSERT(process);
    JADE_ASSERT(params);
    JADE_ASSERT(network_id);

    char network[MAX_NETWORK_NAME_LEN];
    size_t network_len;
    rpc_get_string("network", sizeof(network), params, network, &network_len);
    *network_id = network_from_name(network_len ? network : NULL);

    if (*network_id == NETWORK_NONE) {
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract valid network from parameters");
        return false;
    }
    if (!keychain_is_network_id_consistent(*network_id)) {
        jade_process_reject_message(process, CBOR_RPC_NETWORK_MISMATCH, "Network type inconsistent with prior usage");
        return false;
    }
    return true;
}

// Extract 'epoch' field from message and use to set internal clock
int params_set_epoch_time(CborValue* params, const char** errmsg)
{
    JADE_ASSERT(params);
    JADE_INIT_OUT_PPTR(errmsg);

    uint64_t epoch = 0;
    if (!rpc_get_uint64("epoch", params, &epoch)) {
        *errmsg = "Failed to extract valid epoch value from parameters";
        return CBOR_RPC_BAD_PARAMETERS;
    }

    // Set the epoch time
    const struct timeval tv = { .tv_sec = epoch, .tv_usec = 0 };
    const int res = settimeofday(&tv, NULL);
    if (res) {
        JADE_LOGE("settimeofday() failed error: %d", res);
        *errmsg = "Failed to set time";
        return CBOR_RPC_INTERNAL_ERROR;
    }

    // Return no-error
    return 0;
}
#endif // AMALGAMATED_BUILD
