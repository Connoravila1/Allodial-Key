#include <sdkconfig.h>

// The air-gap QR transport exists only on boards with a camera
#if !defined(AMALGAMATED_BUILD) && defined(CONFIG_HAS_CAMERA)
#include "bcur.h"
#include "jade_assert.h"
#include "qrcode.h"
#include "qrscan.h"
#include "ui.h"
#include "utils/malloc_ext.h"
#include "utils/util.h"

#include <cbor.h>
#include <ur_decoder.h>
#include <ur_encoder.h>

const char BCUR_TYPE_AUTHORITY_RPC[] = "authority-rpc";

static const char BCUR_PREFIX[] = "ur:";

// Index is QR 'version' (ie size), value is the capacity of
// 'alphanumeric' mode - which is what we use for bcur display
// as restricted to uppercase (assumes BCUR_QR_ECC).
// See: https://www.qrcode.com/en/about/version.html - 'Alphanumeric'
static const uint32_t QR_ALPHANUMERIC_CAPACITY[] = { 0, 25, 47, 77, 114, 154, 195, 224, 279, 335, 395, 468, 535 };

// Index is QR 'version' (ie size), value is the scale factor
// used to get an image as large as sensibly fits the Jade screen.
// NOTE: we can scale up more on larger screens
#if CONFIG_DISPLAY_WIDTH >= 480 && CONFIG_DISPLAY_HEIGHT >= 220
static const uint32_t QR_SCALE_FACTOR[] = { 0, 10, 8, 7, 6, 5, 5, 4, 4, 4, 3, 3, 3 };
#elif CONFIG_DISPLAY_WIDTH >= 320 && CONFIG_DISPLAY_HEIGHT >= 170
static const uint32_t QR_SCALE_FACTOR[] = { 0, 8, 6, 5, 5, 4, 4, 3, 3, 3, 2, 2, 2 };
#else
static const uint32_t QR_SCALE_FACTOR[] = { 0, 6, 5, 4, 4, 3, 3, 2, 2, 2, 2, 2, 2 };
#endif

// NOTE: educated-guesswork/reverse-engineered - pass this value into bcur encoder
// to get a series of text fragments which are within 'capacity' - ie. within the
// capacity of the qr code version we are intending to use.
// max_frag_size = target-capacity - length of the type label - 12 for 'UR:' and
// '/123-123/' - "magic number" 42 (for the cbor+metadata overhead) then halved, as
// it's 2 encoding chars per underlying byte.
// See function 'bcur_check_fragment_sizes()' below for the test of this macro.
#define BCUR_MAX_FRAGMENT_SIZE(capacity, type) ((capacity - strlen(type) - 12 - 42) / 2)

// The ECC mode we use for BCUR QR display
#define BCUR_QR_ECC ECC_LOW

// For every 3 pure data fragments, add one fountain-code fragment.
// This should assist where a frame is missed by the scanner.
// Add a maximum of 100 fountain-code fragments, just for sanity's sake.
#define BCUR_NUM_FRAGMENTS(num_pure_fragments)                                                                         \
    (num_pure_fragments <= 300 ? 4 * num_pure_fragments / 3 : num_pure_fragments + 100)

// Support scanning a bc-ur qr-code - single-frame or animated/multi-frame.
// Context passed to collect_any_bcur() via qr_data->ctx.
// NOTE: the decoder is replaced on a recoverable failure, so this struct - not
// the decoder pointer - is what the caller holds on to.
typedef struct {
    ur_decoder_t* decoder;
    // Set when scanning stopped because the message can never be assembled.
    // The caller reports it once the camera activity has been torn down.
    const char* fatal_error;
} bcur_scan_ctx_t;

// Adds a scanned bc-ur qr the bcur decoder - only returns true when the decoder is complete.
// ie. collates multiple frames until the entire bc-ur data is complete.
// If the qr-code scanned is not a bc-ur part, return success immediately.
// Updates associated progress-bar as parts are scanned.
static bool collect_any_bcur(qr_data_t* qr_data)
{
    JADE_ASSERT(qr_data);
    JADE_ASSERT(qr_data->len);
    JADE_ASSERT(qr_data->ctx);
    JADE_ASSERT(qr_data->progress_bar);
    JADE_ASSERT(qr_data->data[qr_data->len] == '\0');

    bcur_scan_ctx_t* const ctx = (bcur_scan_ctx_t*)qr_data->ctx;
    JADE_ASSERT(ctx->decoder);

    if (qr_data->len < sizeof(BCUR_PREFIX)
        || strncasecmp((const char*)qr_data->data, BCUR_PREFIX, sizeof(BCUR_PREFIX) - 1)) {
        // Not bc-ur - return immediately
        update_progress_bar(qr_data->progress_bar, 1, 1);
        return true;
    }

    // The scanned data looks like a bcur code or fragment, add it to the bcur decoder
    // and return true only when the bcur decoder says the message is complete.
    const ur_decoder_state_t state = ur_decoder_receive_part(ctx->decoder, (const char*)qr_data->data);

    // Permanent policy failure: the message declares a sequence length or size
    // this build can never assemble, so no amount of further scanning will
    // complete it. Stop the camera loop and let the caller report it, rather
    // than spinning indefinitely with no feedback.
    // NOTE: the UI call belongs in the caller - this runs on the camera task
    // with the camera activity current.
    if (state == UR_DECODER_ERROR_UNSUPPORTED_SIZE) {
        JADE_LOGE("bcur message exceeds the decoder's size limits - abandoning scan");
        ctx->fatal_error = "QR data too large";
        return true;
    }

    // On hard failure (terminal but unsuccessful - eg. checksum mismatch), reset the decoder
    // NOTE: transient errors (eg. a misread frame) are not terminal - keep feeding parts
    if (ur_decoder_state_is_terminal(state) && state != UR_DECODER_OK) {
        JADE_LOGE("Failure to scan bcur data - resetting the decoder");
        ur_decoder_free(ctx->decoder);
        ctx->decoder = ur_decoder_new();
        JADE_ASSERT(ctx->decoder);
        // Reset the bar so the restart is visible rather than silent.
        update_progress_bar(qr_data->progress_bar, 100, 0);
        return false;
    }

    // Update associated progress bar using the weighted estimate, which also
    // credits mixed fountain parts that have not yet resolved a pure fragment.
    // If not fully decoded don't show a full bar - cap at 'almost done'.
    const bool decoded = state == UR_DECODER_OK;
    if (!ur_decoder_state_is_error(state)) {
        if (decoded) {
            update_progress_bar(qr_data->progress_bar, 100, 100);
        } else {
            const float estimate = ur_decoder_estimated_percent_complete_weighted(ctx->decoder);
            const size_t pcnt = estimate * 100.0f;
            update_progress_bar(qr_data->progress_bar, 100, pcnt < 99 ? pcnt : 99);
        }
    }

    // Return true if complete
    return decoded;
}

bool bcur_scan_qr(const char* prompt_text, char** output_type, uint8_t** output, size_t* output_len, size_t offset,
    const char* help_url)
{
    // prompt_text is optional
    JADE_INIT_OUT_PPTR(output_type);
    JADE_INIT_OUT_PPTR(output);
    JADE_INIT_OUT_SIZE(output_len);

    bcur_scan_ctx_t scan_ctx = { .decoder = ur_decoder_new(), .fatal_error = NULL };
    JADE_ASSERT(scan_ctx.decoder);
    progress_bar_t progress_bar = {};
    qr_data_t qr_data = { .len = 0, .is_valid = collect_any_bcur, .ctx = &scan_ctx, .progress_bar = &progress_bar };

    // Scan qr code using the bcur decoder to collate multiple frames if required
    // NOTE: collect_any_bcur() may replace the decoder (on hard failure), so always
    // reach it through scan_ctx rather than caching the pointer.
    const bool scanned = jade_camera_scan_qr(&qr_data, prompt_text, QR_GUIDE_SHOW, help_url);
    ur_decoder_t* const urdecoder = scan_ctx.decoder;

    if (scan_ctx.fatal_error) {
        // Scanning was abandoned because the message can never be assembled -
        // report it here, now the camera activity has gone.
        await_error(scan_ctx.fatal_error);
        ur_decoder_free(urdecoder);
        return false;
    }

    if (!scanned) {
        // User exited without completing scanning
        ur_decoder_free(urdecoder);
        return false;
    }

    // Copy output into output params - caller takes ownership
    if (ur_decoder_get_state(urdecoder) == UR_DECODER_OK) {
        // bcur message scanned - extract from decoder and return the payload
        // NOTE: the result is borrowed from the decoder, and freed with it
        const ur_result_t* const result = ur_decoder_get_result(urdecoder);
        JADE_ASSERT(result && result->cbor_data && result->cbor_len && result->type);

        // Copy payload and bc-ur type
        *output = JADE_MALLOC_PREFER_SPIRAM(result->cbor_len + offset);
        memcpy(*output + offset, result->cbor_data, result->cbor_len);
        *output_len = result->cbor_len + offset;
        *output_type = strdup(result->type);
    } else {
        // Not a bc-ur code - copy straight payload and append a nul-terminator.
        // Leave bc-ur type as NULL to indicate data was not a bc-ur payload.
        *output = JADE_MALLOC(qr_data.len + offset + 1);
        memcpy(*output + offset, qr_data.data, qr_data.len);
        (*output)[qr_data.len + offset] = '\0';
        *output_len = qr_data.len + offset;
        *output_type = NULL;
    }

    // Free the decoder and return true (as we scanned data successfully)
    ur_decoder_free(urdecoder);
    return true;
}

// Encodes the passed payload into a set of one or more BC-UR fragments with the given 'type'.
// These are then rendered as a set of QR codes of the passed version/size.
// NOTE: input is expected to be a valid CBOR message, although this is not validated
// Caller takes ownership of the icons returned.
// NOTE Only supports qr-versions from 4 to 12  (4, 6 and 12 fit nicely on a v1 Jade screen, and
// 4, 6 and 9 on the larger v2 screen (with greater scaling)).
// Number of 'pure' data fragments a payload of 'len' will split into at this
// qr version, without building an encoder.
static size_t bcur_num_pure_fragments(const size_t len, const char* bcur_type, const uint8_t qr_version)
{
    JADE_ASSERT(bcur_type);
    JADE_ASSERT(qr_version >= 4);
    JADE_ASSERT(qr_version <= 12);

    const uint16_t capacity = QR_ALPHANUMERIC_CAPACITY[qr_version];
    const uint16_t max_fragment_size = BCUR_MAX_FRAGMENT_SIZE(capacity, bcur_type);
    JADE_ASSERT(max_fragment_size > 0);
    return (len + max_fragment_size - 1) / max_fragment_size;
}

bool bcur_can_create_qr_icons(const size_t len, const char* bcur_type, const uint8_t qr_version)
{
    JADE_ASSERT(bcur_type);
    JADE_ASSERT(len);

    // A stream with more fragments than the decoder's cap can never be read
    // back - by this device or any other cUR-based one - and there is no
    // feedback while scanning beyond the scan simply never completing. Refuse
    // to generate it. UR_MAX_SEQ_LEN comes from the decoder's own header so
    // the two cannot drift apart.
    return bcur_num_pure_fragments(len, bcur_type, qr_version) <= UR_MAX_SEQ_LEN && len <= UR_MAX_MESSAGE_LEN;
}

void bcur_create_qr_icons(const uint8_t* payload, const size_t len, const char* bcur_type, const uint8_t qr_version,
    Icon** icons, size_t* num_icons)
{
    JADE_ASSERT(payload);
    JADE_ASSERT(len);
    JADE_ASSERT(bcur_type);
    JADE_ASSERT(qr_version >= 4);
    JADE_ASSERT(qr_version <= 12);
    JADE_INIT_OUT_PPTR(icons);
    JADE_INIT_OUT_SIZE(num_icons);

    // The 'bcur_max_fragment_size' passed into the encoder is the number of payload bytes to aim to put into
    // each fragment. The final fragment is much larger as also contains metadata/checksums, is then encoded
    // into ascii using 'codewords' (which is two characters per byte), and then has a text header - but it is
    // this final size that must respect the QR code capacity. The 'BCUR_MAX_FRAGMENT_SIZE()' macro should yield
    // the maximum amount of payload data for each fragment, and there are asserts to check - but if tweaking the
    // qrcode version we need to check the passed 'capacity' produces fragments <= 'qrcode_alphanumeric_capacity'
    // as the qrcode.c library is not very robust if too much data is passed to 'qrcode_initText()'.
    const uint16_t qrcode_alphanumeric_capacity = QR_ALPHANUMERIC_CAPACITY[qr_version];
    const uint16_t bcur_max_fragment_size = BCUR_MAX_FRAGMENT_SIZE(qrcode_alphanumeric_capacity, bcur_type);
    JADE_ASSERT(bcur_max_fragment_size < qrcode_alphanumeric_capacity); // didn't 'under'flow

    // Encode the message as bc-ur
    JADE_LOGI("BC-UR encoding payload length %u as type %s", len, bcur_type);
    JADE_LOGI("Targetting qr-code version %u, capacity %u (alphanumeric mode), using max fragment size %u", qr_version,
        qrcode_alphanumeric_capacity, bcur_max_fragment_size);
    ur_encoder_t* const encoder = ur_encoder_new(bcur_type, payload, len, bcur_max_fragment_size, 0, 8);
    JADE_ASSERT(encoder);
    const size_t min_num_fragments = ur_encoder_seq_len(encoder); // the number of 'pure' data fragments
    const size_t num_fragments = BCUR_NUM_FRAGMENTS(min_num_fragments); // add some fountain-code fragments
    JADE_ASSERT(num_fragments >= min_num_fragments);
    // Callers must have checked bcur_can_create_qr_icons() - producing a stream
    // beyond the decoder's cap would yield QRs that cannot be scanned back.
    JADE_ASSERT(min_num_fragments <= UR_MAX_SEQ_LEN);
    JADE_LOGI("Encoded payload length %u as %u pure fragments and %u fountain-code fragments", len, min_num_fragments,
        num_fragments - min_num_fragments);

    // Underlying qrcode data/work area - opaque
    uint8_t* qrbuffer = JADE_MALLOC(qrcode_getBufferSize(qr_version));

    // Convert to 'num_fragments' qr-code icons
    // NOTE: fragments are uppercase, to conform to 'alphanumeric' qr mode
    Icon* const qr_icons = JADE_MALLOC(num_fragments * sizeof(Icon));
    for (int ifrag = 0; ifrag < num_fragments; ++ifrag) {
        char* fragment = NULL;
        const bool have_part = ur_encoder_next_part(encoder, &fragment);
        JADE_ASSERT(have_part);
        const size_t fragment_len = strlen(fragment);
        JADE_LOGI("Fragment %u, making qr-code icon with data (length: %u): %s", ifrag, fragment_len, fragment);

        // We assert here that our BCUR_MAX_FRAGMENT_SIZE() macro did not come up
        // with a size that was too large for the qr-code target.
        JADE_ASSERT(fragment_len <= qrcode_alphanumeric_capacity);

        QRCode qrcode;
        const int qret = qrcode_initText(&qrcode, qrbuffer, qr_version, BCUR_QR_ECC, fragment);
        JADE_ASSERT(qret == 0);
        free(fragment);

        // Convert fragment to Icon
        qrcode_toIcon(&qrcode, qr_icons + ifrag, QR_SCALE_FACTOR[qr_version]);
    }
    JADE_ASSERT(ur_encoder_is_complete(encoder));

    free(qrbuffer);
    ur_encoder_free(encoder);

    // Return the created icons
    *icons = qr_icons;
    *num_icons = num_fragments;
}

#ifdef CONFIG_LIBJADE
// NOTE: iterative test for the BCUR_MAX_FRAGMENT_SIZE() macro which yields the input
// 'max fragment size' (of payload data) to produce output bcur-encoded fragments close to
// (but not more than!) the desired qr-code capacity.
// NOTE: takes a while to run and thrashes the heap so only run in libjade
bool bcur_check_fragment_sizes(void)
{
    // Test various versions, with various message types, and various payload lengths
    bool overflowed = false;
    const uint8_t versions[] = { 4, 6, 12 }; // the versions & ur-types of interest
    const char* types[] = { BCUR_TYPE_AUTHORITY_RPC };
    uint8_t payload[4096];

    for (uint8_t iver = 0; iver < sizeof(versions); ++iver) {
        const uint8_t ver = versions[iver];
        const size_t capacity = QR_ALPHANUMERIC_CAPACITY[ver];
        JADE_LOGI("Testing version %u, capacity %u", ver, capacity);

        for (uint8_t itype = 0; itype < sizeof(types) / sizeof(types[0]); ++itype) {
            const char* type = types[itype];
            const size_t maxlen = BCUR_MAX_FRAGMENT_SIZE(capacity, type);
            JADE_ASSERT(maxlen < capacity);
            JADE_LOGI("Testing type %s, maxlen %u", type, maxlen);
            size_t max = 0;

            for (size_t len = maxlen - 8; len < sizeof(payload); ++len) {
                ur_encoder_t* const encoder = ur_encoder_new(type, payload, len, maxlen, 0, 8);
                JADE_ASSERT(encoder);

                char* fragment = NULL;
                const bool have_part = ur_encoder_next_part(encoder, &fragment);
                JADE_ASSERT(have_part);
                const size_t fraglen = strlen(fragment);
                if (fraglen + 4 > capacity) {
                    // In truth fraglen == capacity is valid, but later parts (and of larger payloads)
                    // are larger as the ascii sequence numbers get longer - eg. '/1-6/' vs. '367-826'
                    // so we as we only test the first part we'll insist on a margin to allow for this.
                    JADE_LOGE("len %u -> %u", len, fraglen);
                    overflowed = true;
                }
                if (fraglen > max) {
                    max = fraglen;
                }
                free(fragment);
                ur_encoder_free(encoder);
            }
            JADE_LOGI("max: %u (of target/limit %u)", max, capacity);
        }
    }
    return !overflowed;
}
#endif
#endif // !AMALGAMATED_BUILD && CONFIG_HAS_CAMERA
