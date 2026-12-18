#ifndef AMALGAMATED_BUILD
#include "storage.h"
#include "jade_assert.h"
#include "keychain.h"
#include "utils/util.h"

#include <esp_system.h>
#include <nvs_flash.h>
#include <string.h>
#include <wally_crypto.h>

#ifdef CONFIG_NVS_ENCRYPTION
// As named in partitions.csv file
static const char* NVS_KEYS_PARTITION_LABEL = "nvs_key";
#endif

static const char* const DEFAULT_NAMESPACE = "PIN";

static const char* PIN_COUNTER_FIELD = "counter";
static const char* BLOB_FIELD = "blob";
static const char* SEEDS_FIELD = "seeds"; // the seeds of slots 2 and up (keychain.c), under the same key as the blob
static const char* KEY_FLAGS_FIELD = "keyflags";
static const char* WALLET_ERASE_PIN = "walleterasepin";

static const char* HOLDER_FIELD = "holders";

static const char* NETWORK_TYPE_FIELD = "networktype";
static const char* IDLE_TIMEOUT_FIELD = "idletimeout";
static const char* BRIGHTNESS_FIELD = "brightness";
static const char* GUI_FLAGS_FIELD = "guiflags";

// Deprecated/removed keys
static const char* CLICK_EVENT_FIELD = "clickevent";

static const char* const nvs_namespaces[] = { DEFAULT_NAMESPACE };

// NOTE: esp-idf reserve the final page of nvs entries for internal use (for defrag/consolidation)
// See: https://github.com/espressif/esp-idf/issues/5247#issuecomment-1048604221
// If the 'free entries' appears to include these entries, deduct them from the value returned.
#ifdef CONFIG_IDF_TARGET_ESP32S3
#define ESP_NVS_PARTITION_SIZE (64 * 1024)
#else
#define ESP_NVS_PARTITION_SIZE (16 * 1024)
#endif

#define ESP_NVS_PAGE_OVERHEAD (32 + 32)
#define ESP_NVS_ENTRY_SIZE 32
#define ESP_NVS_ENTRIES_PER_PAGE 126
#define ESP_NVS_PAGE_SIZE ((ESP_NVS_ENTRIES_PER_PAGE * ESP_NVS_ENTRY_SIZE) + ESP_NVS_PAGE_OVERHEAD)
// NOTE: ESP_NVS_PAGE_SIZE should be 4kb

#define ESP_NVS_PAGES (ESP_NVS_PARTITION_SIZE / ESP_NVS_PAGE_SIZE)
#define ESP_NVS_TOTAL_ENTRIES (ESP_NVS_PAGES * ESP_NVS_ENTRIES_PER_PAGE)

#define ESP_NVS_RESERVED_PAGES 1
#define ESP_NVS_RESERVED_ENTRIES (ESP_NVS_RESERVED_PAGES * ESP_NVS_ENTRIES_PER_PAGE)

// Building block macros for the store/read/erase functions.
// They all close the storage and return false on any error.

// Macro open nvs before a read or write
#define STORAGE_OPEN(h, ns, rwflags)                                                                                   \
    do {                                                                                                               \
        const esp_err_t err = nvs_open(ns, rwflags, &h);                                                               \
        if (err != ESP_OK) {                                                                                           \
            JADE_LOGE("nvs_open() for %s failed: %u", ns, err);                                                        \
            return false;                                                                                              \
        }                                                                                                              \
    } while (false)

// Macro to persist a known-length blob to nvs
#define STORAGE_SET_BLOB(h, k, v, l)                                                                                   \
    do {                                                                                                               \
        const esp_err_t err = nvs_set_blob(h, k, v, l);                                                                \
        if (err != ESP_OK) {                                                                                           \
            JADE_LOGE("nvs_set_blob() for %s failed: %u", k, err);                                                     \
            nvs_close(h);                                                                                              \
            return false;                                                                                              \
        }                                                                                                              \
    } while (false)

// Macro to persist a nul terminated string to nvs
#define STORAGE_SET_STRING(h, k, v)                                                                                    \
    do {                                                                                                               \
        const esp_err_t err = nvs_set_str(h, k, v);                                                                    \
        if (err != ESP_OK) {                                                                                           \
            JADE_LOGE("nvs_set_str() for %s failed: %u", k, err);                                                      \
            nvs_close(h);                                                                                              \
            return false;                                                                                              \
        }                                                                                                              \
    } while (false)

// Macro to fetch a variable-length blob from nvs
#define STORAGE_GET_BLOB(h, k, v, l, pw)                                                                               \
    do {                                                                                                               \
        *pw = l;                                                                                                       \
        const esp_err_t err = nvs_get_blob(h, k, v, pw);                                                               \
        if (err != ESP_OK) {                                                                                           \
            if (err == ESP_ERR_NVS_NOT_FOUND) {                                                                        \
                JADE_LOGI("nvs_get_blob() for %s - not found", k);                                                     \
            } else {                                                                                                   \
                JADE_LOGE("nvs_get_blob() for %s failed: %u", k, err);                                                 \
            }                                                                                                          \
            nvs_close(h);                                                                                              \
            return false;                                                                                              \
        }                                                                                                              \
    } while (false)

// Macro to fetch a nul terminated string from nvs
#define STORAGE_GET_STRING(h, k, v, l, pw)                                                                             \
    do {                                                                                                               \
        *pw = l;                                                                                                       \
        const esp_err_t err = nvs_get_str(h, k, v, pw);                                                                \
        if (err != ESP_OK) {                                                                                           \
            if (err == ESP_ERR_NVS_NOT_FOUND) {                                                                        \
                JADE_LOGI("nvs_get_str() for %s - not found", k);                                                      \
            } else {                                                                                                   \
                JADE_LOGE("nvs_get_str() for %s failed: %u", k, err);                                                  \
            }                                                                                                          \
            nvs_close(h);                                                                                              \
            return false;                                                                                              \
        }                                                                                                              \
    } while (false)

// Macro to erase an keyed entry from nvs
#define STORAGE_ERASE(h, k)                                                                                            \
    do {                                                                                                               \
        const esp_err_t err = nvs_erase_key(h, k);                                                                     \
        if (err != ESP_OK && err != ESP_ERR_NVS_NOT_FOUND) {                                                           \
            JADE_LOGE("nvs_erase_key() for %s failed: %u", k, err);                                                    \
            nvs_close(h);                                                                                              \
            return false;                                                                                              \
        }                                                                                                              \
    } while (false)

// Macro to commit changes to nvs after one or more updates/erasures
#define STORAGE_COMMIT(h)                                                                                              \
    do {                                                                                                               \
        const esp_err_t err = nvs_commit(h);                                                                           \
        if (err != ESP_OK) {                                                                                           \
            JADE_LOGE("nvs_commit() failed: %u", err);                                                                 \
            nvs_close(h);                                                                                              \
            return false;                                                                                              \
        }                                                                                                              \
    } while (false)

// Common code to close nvs after access
#define STORAGE_CLOSE(h)                                                                                               \
    do {                                                                                                               \
        nvs_close(h);                                                                                                  \
    } while (false)

static bool store_blob(const char* ns, const char* name, const uint8_t* data, const size_t len)
{
    JADE_ASSERT(ns);
    JADE_ASSERT(name);
    JADE_ASSERT(data);
    JADE_ASSERT(len > 0);

    nvs_handle handle;
    STORAGE_OPEN(handle, ns, NVS_READWRITE);
    STORAGE_SET_BLOB(handle, name, data, len);
    STORAGE_COMMIT(handle);
    STORAGE_CLOSE(handle);
    return true;
}

static bool read_blob(const char* ns, const char* name, uint8_t* data, const size_t len, size_t* written)
{
    JADE_ASSERT(ns);
    JADE_ASSERT(name);
    JADE_ASSERT(data);
    JADE_ASSERT(len > 0);
    JADE_INIT_OUT_SIZE(written);

    nvs_handle handle;
    STORAGE_OPEN(handle, ns, NVS_READONLY);
    STORAGE_GET_BLOB(handle, name, data, len, written);
    STORAGE_CLOSE(handle);
    return true;
}

static bool read_blob_fixed(const char* ns, const char* name, uint8_t* data, const size_t len)
{
    size_t written;
    if (!read_blob(ns, name, data, len, &written)) {
        return false;
    }
    if (written != len) {
        JADE_LOGE("nvs_get_blob_fixed() for %s unexpected length - expected: %u, got: %u)", name, len, written);
        return false;
    }
    return true;
}

static bool store_string(const char* ns, const char* name, const char* str)
{
    JADE_ASSERT(ns);
    JADE_ASSERT(name);
    JADE_ASSERT(str);

    nvs_handle handle;
    STORAGE_OPEN(handle, ns, NVS_READWRITE);
    STORAGE_SET_STRING(handle, name, str);
    STORAGE_COMMIT(handle);
    STORAGE_CLOSE(handle);
    return true;
}

static bool read_string(const char* ns, const char* name, char* str, const size_t len, size_t* written)
{
    JADE_ASSERT(ns);
    JADE_ASSERT(name);
    JADE_ASSERT(str);
    JADE_ASSERT(len > 0);
    JADE_INIT_OUT_SIZE(written);

    nvs_handle handle;
    STORAGE_OPEN(handle, ns, NVS_READONLY);
    STORAGE_GET_STRING(handle, name, str, len, written);
    STORAGE_CLOSE(handle);
    return true;
}

static bool erase_key(const char* ns, const char* name)
{
    JADE_ASSERT(ns);
    JADE_ASSERT(name);

    nvs_handle handle;
    STORAGE_OPEN(handle, ns, NVS_READWRITE);
    STORAGE_ERASE(handle, name);
    STORAGE_COMMIT(handle);
    STORAGE_CLOSE(handle);
    return true;
}

// NOTE: 'namespace' is optional (NULL implies all namespaces)
size_t get_entry_count(const char* namespace, const nvs_type_t type)
{
    size_t count = 0;
    nvs_iterator_t it = NULL;
    esp_err_t res = nvs_entry_find(NVS_DEFAULT_PART_NAME, namespace, type, &it);
    while (res == ESP_OK && it != NULL) {
        res = nvs_entry_next(&it);
        ++count;
    }
    return count;
}

// NOTE: 'namespace' is optional (NULL implies all namespaces)
static bool key_name_exists(const char* name, const char* namespace, const nvs_type_t type)
{
    JADE_ASSERT(name);

    nvs_iterator_t it = NULL;
    esp_err_t res = nvs_entry_find(NVS_DEFAULT_PART_NAME, namespace, type, &it);
    while (res == ESP_OK && it != NULL) {
        nvs_entry_info_t info;
        nvs_entry_info(it, &info);
        if (strcmp(name, info.key) == 0) {
            nvs_release_iterator(it);
            return true;
        }
        res = nvs_entry_next(&it);
    }

    return false;
}

// NOTE: 'namespace' is optional (NULL implies all namespaces)
static bool get_all_key_names(const char* namespace, const nvs_type_t type, char names[][NVS_KEY_NAME_MAX_SIZE],
    const size_t num_names, size_t* num_written)
{
    JADE_ASSERT(names);
    JADE_ASSERT(*names);
    JADE_ASSERT(num_names > 0);
    JADE_INIT_OUT_SIZE(num_written);

    size_t count = 0;
    nvs_iterator_t it = NULL;
    esp_err_t res = nvs_entry_find(NVS_DEFAULT_PART_NAME, namespace, type, &it);
    while (res == ESP_OK && it != NULL && count < num_names) {
        nvs_entry_info_t info;
        nvs_entry_info(it, &info);
        strcpy(names[count], info.key);
        res = nvs_entry_next(&it);
        ++count;
    }

    if (it) {
        nvs_release_iterator(it);
    }

    *num_written = count;
    return count <= num_names;
}

static esp_err_t init_nvs_flash(void)
{
    esp_err_t err;

#ifdef CONFIG_NVS_ENCRYPTION
    JADE_LOGI("Looking for nvs keys");
    const esp_partition_t* part_keys = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_NVS_KEYS, NVS_KEYS_PARTITION_LABEL);
    JADE_ASSERT_MSG(part_keys, "Unable to find nvs_keys partition");
    JADE_ASSERT(part_keys->encrypted);

    JADE_LOGI("Loading nvs keys");
    nvs_sec_cfg_t cfg;
    err = nvs_flash_read_security_cfg(part_keys, &cfg);
    if (err != ESP_OK) {
        JADE_LOGI("Loading nvs keys failed - creating keys");
        err = nvs_flash_generate_keys(part_keys, &cfg);
    }

    if (err == ESP_OK) {
        JADE_LOGI("Calling nvs_flash_secure_init()");
        err = nvs_flash_secure_init(&cfg);
    }
    wally_bzero(&cfg, sizeof(cfg));
#else
    JADE_LOGI("Calling nvs_flash_init()");
    err = nvs_flash_init();
#endif

    return err;
}

bool storage_init(void)
{
#ifndef CONFIG_LOG_DEFAULT_LEVEL_NONE
    esp_log_level_set("nvs", ESP_LOG_ERROR);
#endif

    esp_err_t err = init_nvs_flash();

    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        JADE_LOGW("init returned: %u - erasing and reinitialising", err);
        if (storage_erase()) {
            err = init_nvs_flash();
            if (err != ESP_OK) {
                JADE_LOGE("Re-init failed: %u", err);
            }
        }
    }

    if (err != ESP_OK) {
        return false;
    }

    // Open and close each used namespace so idf creates the namespace objects it retains
    // for the partition's lifetime now, at device boot. This avoids fragmentation if a
    // namespace is created after a large transient allocation.
    nvs_handle_t handle;
    for (size_t i = 0; i < sizeof(nvs_namespaces) / sizeof(nvs_namespaces[0]); ++i) {
        err = nvs_open(nvs_namespaces[i], NVS_READWRITE, &handle);
        if (err != ESP_OK) {
            JADE_LOGE("Failed to open namespace %s: %u", nvs_namespaces[i], err);
            return false;
        }
        nvs_close(handle);
    }

    erase_key(DEFAULT_NAMESPACE, CLICK_EVENT_FIELD); // Erase now-deprecated key

    return true;
}

// Erase flash
bool storage_erase(void)
{
    const esp_err_t err = nvs_flash_erase();
    if (err != ESP_OK) {
        JADE_LOGE("nvs_flash_erase() failed: %u", err);
        return false;
    }
    return true;
}

bool storage_get_stats(size_t* entries_used, size_t* entries_free)
{
    JADE_ASSERT(entries_used);
    JADE_ASSERT(entries_free);

    nvs_stats_t stats;
    if (nvs_get_stats(NVS_DEFAULT_PART_NAME, &stats) != ESP_OK) {
        return false;
    }

    *entries_used = stats.used_entries;

    // NOTE: esp-idf reserve the final page of nvs entries for internal use (for defrag/consolidation)
    // See: https://github.com/espressif/esp-idf/issues/5247#issuecomment-1048604221
    // If the 'free entries' appears to include these entries, deduct them from the value returned.
    if (stats.free_entries >= ESP_NVS_RESERVED_ENTRIES
        && stats.used_entries + stats.free_entries == ESP_NVS_TOTAL_ENTRIES) {
        *entries_free = stats.free_entries - ESP_NVS_RESERVED_ENTRIES;
    } else {
        JADE_LOGW("Fewer (free?) NVS entries than expected - is the 'reserved' page now not reported?");
        *entries_free = stats.free_entries;
    }
    return true;
}

bool storage_key_name_valid(const char* name)
{
    // Allow ascii 33-126 incl - ie. letters, numbers and other printable/punctuation characters
    // NOTE: space and \n are disallowed.
    // Also check length.
    const char* pch = name;
    while (*pch != '\0') {
        if ((pch - name) >= NVS_KEY_NAME_MAX_SIZE) {
            return false;
        }
        const unsigned char c = *pch;
        if (!safe_isgraph(c)) {
            return false;
        }
        ++pch;
    }
    return pch > name;
}

void storage_key_name_make_valid(char* name)
{
    // Make name conform to the same rules as storage_key_name_valid()
    // by replacing any non-conforming characters with '_'.
    // Truncate if name is too long.
    // Assert name is not an empty string.
    char* pch = name;
    while (*pch != '\0') {
        if ((pch - name) >= NVS_KEY_NAME_MAX_SIZE) {
            *pch = '\0';
            return;
        }
        const unsigned char c = *pch;
        if (!safe_isgraph(c)) {
            *pch = '_';
        }
        ++pch;
    }
    JADE_ASSERT(pch > name);
}

bool storage_set_encrypted_blob(const uint8_t* encrypted, const size_t encrypted_len)
{
    JADE_ASSERT(encrypted);
    if (!storage_restore_counter()) {
        return false;
    }
    return store_blob(DEFAULT_NAMESPACE, BLOB_FIELD, encrypted, encrypted_len);
}

bool storage_get_encrypted_blob(uint8_t* encrypted, const size_t encrypted_len, size_t* written)
{
    return read_blob(DEFAULT_NAMESPACE, BLOB_FIELD, encrypted, encrypted_len, written);
}

bool storage_set_seeds_blob(const uint8_t* encrypted, const size_t encrypted_len)
{
    JADE_ASSERT(encrypted);
    return store_blob(DEFAULT_NAMESPACE, SEEDS_FIELD, encrypted, encrypted_len);
}

bool storage_get_seeds_blob(uint8_t* encrypted, const size_t encrypted_len, size_t* written)
{
    return read_blob(DEFAULT_NAMESPACE, SEEDS_FIELD, encrypted, encrypted_len, written);
}

bool storage_erase_seeds_blob(void) { return erase_key(DEFAULT_NAMESPACE, SEEDS_FIELD); }

bool storage_erase_encrypted_blob(void)
{
    // Try to erase the counter, and the other seeds of the key set
    erase_key(DEFAULT_NAMESPACE, PIN_COUNTER_FIELD);
    erase_key(DEFAULT_NAMESPACE, SEEDS_FIELD);

    // Return whether or not we successfully erase the encrypted key
    return erase_key(DEFAULT_NAMESPACE, BLOB_FIELD);
}

bool storage_decrement_counter(void)
{
    uint8_t counter = storage_get_counter();
    if (counter == 0 || counter > 3) {
        storage_erase_encrypted_blob();
        return false;
    }

    --counter;

    if (!store_blob(DEFAULT_NAMESPACE, PIN_COUNTER_FIELD, &counter, sizeof(counter))) {
        storage_erase_encrypted_blob();
        return false;
    }
    return true;
}

bool storage_restore_counter(void)
{
    const uint8_t counter = 3;
    return store_blob(DEFAULT_NAMESPACE, PIN_COUNTER_FIELD, &counter, sizeof(counter));
}

uint8_t storage_get_counter(void)
{
    uint8_t counter = 0;
    return read_blob_fixed(DEFAULT_NAMESPACE, PIN_COUNTER_FIELD, &counter, sizeof(counter)) ? counter : 0;
}

bool storage_set_network_type_restriction(network_type_t networktype)
{
    return store_blob(DEFAULT_NAMESPACE, NETWORK_TYPE_FIELD, (uint8_t*)&networktype, sizeof(networktype));
}

network_type_t storage_get_network_type_restriction(void)
{
    network_type_t networktype = NETWORK_TYPE_NONE;
    return read_blob_fixed(DEFAULT_NAMESPACE, NETWORK_TYPE_FIELD, (uint8_t*)&networktype, sizeof(networktype))
        ? networktype
        : NETWORK_TYPE_NONE;
}

bool storage_set_idle_timeout(uint16_t timeout)
{
    return store_blob(DEFAULT_NAMESPACE, IDLE_TIMEOUT_FIELD, (const uint8_t*)&timeout, sizeof(timeout));
}

uint16_t storage_get_idle_timeout(void)
{
    uint16_t timeout = 0;
    return read_blob_fixed(DEFAULT_NAMESPACE, IDLE_TIMEOUT_FIELD, (uint8_t*)&timeout, sizeof(timeout)) ? timeout : 0;
}

bool storage_set_brightness(uint8_t brightness)
{
    return store_blob(DEFAULT_NAMESPACE, BRIGHTNESS_FIELD, &brightness, sizeof(brightness));
}

uint8_t storage_get_brightness(void)
{
    uint8_t brightness = 0;
    return read_blob_fixed(DEFAULT_NAMESPACE, BRIGHTNESS_FIELD, &brightness, sizeof(brightness)) ? brightness : 0;
}

bool storage_set_gui_flags(uint8_t gui_flags)
{
    return store_blob(DEFAULT_NAMESPACE, GUI_FLAGS_FIELD, &gui_flags, sizeof(gui_flags));
}

uint8_t storage_get_gui_flags(void)
{
    uint8_t gui_flags = 0;
    return read_blob_fixed(DEFAULT_NAMESPACE, GUI_FLAGS_FIELD, &gui_flags, sizeof(gui_flags)) ? gui_flags : 0;
}

bool storage_set_key_flags(uint8_t flags)
{
    return store_blob(DEFAULT_NAMESPACE, KEY_FLAGS_FIELD, &flags, sizeof(flags));
}

uint8_t storage_get_key_flags(void)
{
    uint8_t flags = 0;
    return read_blob_fixed(DEFAULT_NAMESPACE, KEY_FLAGS_FIELD, &flags, sizeof(flags)) ? flags : 0;
}

bool storage_set_wallet_erase_pin(const uint8_t* pin, const size_t pin_len)
{
    return store_blob(DEFAULT_NAMESPACE, WALLET_ERASE_PIN, pin, pin_len);
}

bool storage_get_wallet_erase_pin(uint8_t* pin, const size_t pin_len)
{
    return read_blob_fixed(DEFAULT_NAMESPACE, WALLET_ERASE_PIN, pin, pin_len);
}

bool storage_erase_wallet_erase_pin(void) { return erase_key(DEFAULT_NAMESPACE, WALLET_ERASE_PIN); }

// The holder records, as one blob: whole records, one after another
bool storage_set_holders(const uint8_t* records, const size_t len)
{
    JADE_ASSERT(records);
    JADE_ASSERT(len > 0 && len <= HOLDERS_MAX * HOLDER_RECORD_LEN && len % HOLDER_RECORD_LEN == 0);
    return store_blob(DEFAULT_NAMESPACE, HOLDER_FIELD, records, len);
}

bool storage_get_holders(uint8_t* records, const size_t records_len, size_t* written)
{
    JADE_ASSERT(records);
    JADE_ASSERT(records_len == HOLDERS_MAX * HOLDER_RECORD_LEN);
    JADE_INIT_OUT_SIZE(written);
    return read_blob(DEFAULT_NAMESPACE, HOLDER_FIELD, records, records_len, written) && *written > 0
        && *written % HOLDER_RECORD_LEN == 0;
}

bool storage_erase_holders(void) { return erase_key(DEFAULT_NAMESPACE, HOLDER_FIELD); }
#endif // AMALGAMATED_BUILD
