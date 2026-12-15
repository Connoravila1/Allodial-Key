#ifndef AMALGAMATED_BUILD
#include "../jade_assert.h"
#include "../keychain.h"
#include "../process.h"
#include "../storage.h"
#include "../ui.h"

#include "process_utils.h"

#ifdef CONFIG_DEBUG_MODE

#ifdef CONFIG_DEBUG_UNATTENDED_CI
void debug_set_pin(uint32_t pin);
#endif

void debug_clean_reset_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    // We expect a current message to be present
    ASSERT_CURRENT_MESSAGE(process, "debug_clean_reset");

    // Pop up a notification that the wallet is being wiped
    await_message("Warning: debug wipe");
    vTaskDelay(250 / portTICK_PERIOD_MS);

    // Clean keychain from memory and storage
    keychain_erase_encrypted();
    keychain_clear();

    // Clean pinserver overrides from storage
    storage_erase_pinserver_cert();
    storage_erase_pinserver_details(STORAGE_PIN_ERASE_PRIVKEY);

#ifdef CONFIG_DEBUG_UNATTENDED_CI
    debug_set_pin(DEBUG_CI_DEFAULT_PIN);
#endif

    jade_process_reply_to_message_ok(process);
    JADE_LOGI("Success");

    return;
}
#endif // CONFIG_DEBUG_MODE
#endif // AMALGAMATED_BUILD
