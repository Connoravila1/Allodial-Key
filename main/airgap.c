#include <sdkconfig.h>

// The air-gap QR transport exists only on boards with a camera
#if !defined(AMALGAMATED_BUILD) && defined(CONFIG_HAS_CAMERA)
#include "airgap.h"

#include "bcur.h"
#include "button_events.h"
#include "gui.h"
#include "idletimer.h"
#include "jade_assert.h"
#include "jade_tasks.h"
#include "process.h"
#include "ui.h"
#include "utils/cbor_rpc.h"
#include "utils/malloc_ext.h"

#include <cbor.h>
#include <string.h>
#include <wally_core.h>

// When we are displaying a BCUR QR code we ensure the timeout is at least this value
// as we don't want the unit to shut down because of apparent inactivity.
#define BCUR_QR_DISPLAY_MIN_TIMEOUT_SECS 300

// QR 'version' (ie size) used to display bcur codes, as for the other BC-UR displays:
// version 6 for the usual short message, and the largest that scales well on the
// screen for a long one (the 9,536-byte hash signature): fewer, denser codes.
#define QR_VER_MID 6
#if CONFIG_DISPLAY_WIDTH >= 320 && CONFIG_DISPLAY_HEIGHT >= 170
#define QR_VER_HIGH 9
#else
#define QR_VER_HIGH 12
#endif

// Messages up to this length are shown at the medium density
#define MID_DENSITY_MAX_LEN 400

// Frames of the screen's animation for each QR code (see GUI_TARGET_FRAMERATE):
// the unattended test build shows them faster
#ifdef CONFIG_DEBUG_UNATTENDED_CI
#define FRAMES_PER_QR 2
#else
#define FRAMES_PER_QR 7
#endif

gui_activity_t* make_show_qr_activity(const char* message[], size_t message_size, Icon* icons, size_t num_icons,
    size_t frames_per_qr_icon, bool show_options_button);

static volatile bool session_active = false;
static volatile bool message_done = false;

bool airgap_session_active(void) { return session_active; }

void airgap_message_done(void) { message_done = true; }

static bool method_is(const char* method, const size_t method_len, const char* name)
{
    return method_len == strlen(name) && !memcmp(method, name, method_len);
}

bool airgap_method_allowed(const char* method, const size_t method_len)
{
    static const char AUTHORITY_PREFIX[] = "authority_";
    if (!method || !method_len) {
        return false;
    }
    // 'cancel' is how the host ends the holder exchange: it does nothing else
    return method_is(method, method_len, "auth_user") || method_is(method, method_len, "get_version_info")
        || method_is(method, method_len, "cancel")
        || (method_len > sizeof(AUTHORITY_PREFIX) - 1 && !memcmp(method, AUTHORITY_PREFIX, sizeof(AUTHORITY_PREFIX) - 1));
}

// A reply taken from the output queue
typedef struct {
    uint8_t* data;
    size_t len;
} airgap_reply_t;

// Outbound message writer: keep a copy, so the queue item is released before
// the (long) display of it
bool airgap_take_reply(const uint8_t* msg, const size_t len, void* ctx)
{
    JADE_ASSERT(msg && len);
    airgap_reply_t* const reply = (airgap_reply_t*)ctx;
    JADE_ASSERT(reply && !reply->data);
    reply->data = JADE_MALLOC_PREFER_SPIRAM(len);
    memcpy(reply->data, msg, len);
    reply->len = len;
    return true;
}

static void free_reply(airgap_reply_t* reply)
{
    if (reply->data) {
        // may hold a holder secret
        wally_bzero(reply->data, reply->len);
        free(reply->data);
    }
    reply->data = NULL;
    reply->len = 0;
}

// Create the activity showing a message as an animated QR (cf. display_bcur_qr()).
// NULL if it is too large to encode as a scannable animation.
static gui_activity_t* create_display_activity(const uint8_t* cbor, const size_t cbor_len)
{
    static const char* message[] = { "Scan this,", "then press", "top left" };

    uint8_t qrcode_version = cbor_len <= MID_DENSITY_MAX_LEN ? QR_VER_MID : QR_VER_HIGH;
    if (!bcur_can_create_qr_icons(cbor_len, BCUR_TYPE_AUTHORITY_RPC, qrcode_version)) {
        qrcode_version = QR_VER_HIGH;
        if (!bcur_can_create_qr_icons(cbor_len, BCUR_TYPE_AUTHORITY_RPC, qrcode_version)) {
            JADE_LOGE("Payload of %u bytes is too large to display as a bc-ur qr", cbor_len);
            return NULL;
        }
    }

    Icon* icons = NULL;
    size_t num_icons = 0;
    bcur_create_qr_icons(cbor, cbor_len, BCUR_TYPE_AUTHORITY_RPC, qrcode_version, &icons, &num_icons);

    const bool show_options_button = false;
    return make_show_qr_activity(message, 3, icons, num_icons, FRAMES_PER_QR, show_options_button);
}

// Show a reply (or device request) as an animated QR until the user says the computer has read it
static void display_reply(const airgap_reply_t* reply)
{
    gui_activity_t* const prev_act = gui_current_activity();
    gui_activity_t* const act = create_display_activity(reply->data, reply->len);
    if (!act) {
        await_error("Data too large for QR");
        return;
    }

    // Keep the hw from sleeping while the code is up
    idletimer_set_min_timeout_secs(BCUR_QR_DISPLAY_MIN_TIMEOUT_SECS);
    gui_set_current_activity(act);
    while (true) {
        // NOTE: waits for a real button press: nothing here is auto-approved in unattended builds
        int32_t ev_id = BTN_EVENT_TIMEOUT;
        if (!gui_activity_wait_event(act, GUI_BUTTON_EVENT, ESP_EVENT_ANY_ID, NULL, &ev_id, NULL, 0)) {
            continue;
        }
        if (ev_id == BTN_QR_BRIGHTNESS) {
            gui_next_qrcode_color();
            gui_repaint(act->root_node);
        } else if (ev_id == BTN_QR_DISPLAY_EXIT) {
            break;
        }
    }
    idletimer_set_min_timeout_secs(0);

    // Free the codes, and back to what was showing
    gui_destroy_current_activity(act, prev_act);
}

// Post a message for the main task, as from the QR source.  'data' has a spare first byte
// for the source.  False (and the user told) if it is not exactly one valid RPC request.
static bool post_message(const char* type, uint8_t* data, const size_t len)
{
    JADE_ASSERT(data && len > 1);

    if (!type) {
        JADE_LOGW("Scanning encountered a non-BC-UR QR code");
        await_error("Not an air-gap code");
        return false;
    }
    if (strcasecmp(BCUR_TYPE_AUTHORITY_RPC, type)) {
        JADE_LOGW("Scanning returned unexpected type %s", type);
        await_error("Unexpected QR type");
        return false;
    }

    // Exactly one complete CBOR RPC request, as the serial reader would accept it
    CborParser parser;
    CborValue value;
    bool valid = cbor_parser_init(data + 1, len - 1, 0, &parser, &value) == CborNoError && cbor_value_is_map(&value);
    if (valid) {
        CborValue end = value;
        valid = cbor_value_advance(&end) == CborNoError && end.source.ptr == data + len && rpc_request_valid(&value);
    }
    if (!valid) {
        JADE_LOGW("Scanned payload is not a valid RPC request");
        await_error("Not a valid request");
        return false;
    }

    data[0] = SOURCE_QR;
    message_done = false;
    if (!jade_process_push_in_message(data, len)) {
        await_error("Request too large");
        return false;
    }
    const bool is_ui = false;
    idletimer_register_activity(is_ui);
    return true;
}

// After a request: show whatever the main task sends back, once it has stopped using the
// screen (it has finished, or is waiting for our next message).  Returns when the
// message has been handled, whether or not it produced a reply.
static void show_replies(void)
{
    while (true) {
        // Read the flag first: a reply sent before it is set must be seen below
        const bool done = message_done;
        airgap_reply_t reply = { 0 };
        if (jade_process_get_out_message(airgap_take_reply, SOURCE_QR, &reply)) {
            while (!message_done && !jade_process_is_awaiting_message()) {
                vTaskDelay(20 / portTICK_PERIOD_MS);
            }
            display_reply(&reply);
            free_reply(&reply);
            return;
        }
        if (done) {
            return;
        }
    }
}

// Tell the main task to give up anything it is waiting for from us: a 'cancel'
static void post_cancel_message(void)
{
    uint8_t cbor_buf[32 + 1];
    CborEncoder root_encoder;
    cbor_encoder_init(&root_encoder, cbor_buf + 1, sizeof(cbor_buf) - 1, 0);

    CborEncoder root_map_encoder; // id, method
    CborError cberr = cbor_encoder_create_map(&root_encoder, &root_map_encoder, 2);
    JADE_ASSERT(cberr == CborNoError);
    add_string_to_map(&root_map_encoder, "id", "qrcancel");
    add_string_to_map(&root_map_encoder, "method", "cancel");
    cberr = cbor_encoder_close_container(&root_encoder, &root_map_encoder);
    JADE_ASSERT(cberr == CborNoError);

    cbor_buf[0] = SOURCE_QR;
    const size_t cbor_len = cbor_encoder_get_buffer_size(&root_encoder, cbor_buf + 1);
    if (!jade_process_push_in_message(cbor_buf, cbor_len + 1)) {
        JADE_LOGW("Failed to post cancel message");
    }
}

static void airgap_task(void* ctx)
{
    JADE_LOGI("Starting air-gap task: %d", xPortGetFreeHeapSize());

    // Drop anything left over from an earlier session
    airgap_reply_t stale = { 0 };
    while (jade_process_get_out_message(airgap_take_reply, SOURCE_QR, &stale)) {
        JADE_LOGW("Discarded stale message from QR queue");
        free_reply(&stale);
    }

    while (true) {
        char* type = NULL;
        uint8_t* data = NULL;
        size_t len = 0;
        const uint32_t offset = 1; // room for the source byte
        if (!bcur_scan_qr("Air gap: scan", &type, &data, &len, offset, NULL)) {
            // The user left, or scanning could not complete
            break;
        }
        const bool posted = post_message(type, data, len);
        wally_bzero(data, len);
        free(data);
        free(type);
        if (posted) {
            show_replies();
        }
    }

    // Hand the screen back: the dashboard locks anything this loop unlocked and redraws
    // when it sees the loop has ended; the 'cancel' ends any exchange still waiting for us
    JADE_LOGI("Air-gap loop ended");
    session_active = false;
    post_cancel_message();

    JADE_LOGI("Air-gap task complete - task stack HWM: %u free", uxTaskGetStackHighWaterMark(NULL));
    vTaskDelete(NULL);
}

void airgap_start(void)
{
    JADE_ASSERT(!session_active);
    session_active = true;
    message_done = false;

    TaskHandle_t task_handle;
    const BaseType_t retval = xTaskCreatePinnedToCore(
        &airgap_task, "airgap_task", 6 * 1024, NULL, JADE_TASK_PRIO_GUI, &task_handle, JADE_CORE_SECONDARY);
    JADE_ASSERT_MSG(retval == pdPASS, "Failed to create airgap_task, xTaskCreatePinnedToCore() returned %d", retval);
}
#endif // !AMALGAMATED_BUILD && CONFIG_HAS_CAMERA
