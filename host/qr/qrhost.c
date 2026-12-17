// The firmware's QR and BC-UR code, built for the host so tests can drive the
// air-gap transport without a camera or a screen (host/authority/qr.py).
//
// This file includes the firmware's own bcur.c and qrcode.c, copied unchanged
// by build.sh next to the shim headers, and links the same k_quirc and cUR
// sources: what it encodes is what the device shows, and what it decodes is
// what the device would read.  Only the thin wrappers below are test code.
#include <string.h>

#include "bcur.c"
#include "qrcode.c"

#include <k_quirc.h>

// Stand-ins for the screens bcur.c's scan loop would draw: never reached here
void update_progress_bar(progress_bar_t* progress_bar, size_t total, size_t current) {}
void await_error(const char* msg) {}
bool jade_camera_scan_qr(qr_data_t* qr_data, const char* text_label, qr_guide_type_t qr_guide_type, const char* help_url)
{
    return false;
}

// -- encoding: the icons the device shows ---------------------------------

static Icon* icons = NULL;
static size_t num_icons = 0;

static void drop_icons(void)
{
    for (size_t i = 0; i < num_icons; ++i) {
        free(icons[i].data);
    }
    free(icons);
    icons = NULL;
    num_icons = 0;
}

// Encode a payload as the animated QR the device would show.  Returns the number of
// codes (frames), or -1 if it cannot be shown at this version.  The icons stay
// until the next call.
int qrh_encode(const uint8_t* payload, size_t len, const char* type, int version)
{
    drop_icons();
    if (!len || version < 4 || version > 12 || !bcur_can_create_qr_icons(len, type, version)) {
        return -1;
    }
    // The firmware only encodes messages it has built, which always suit the encoder: a test's
    // hand-made payload may not, so check as bcur_create_qr_icons() will call it
    ur_encoder_t* probe = ur_encoder_new(
        type, payload, len, BCUR_MAX_FRAGMENT_SIZE(QR_ALPHANUMERIC_CAPACITY[version], type), 0, 8);
    if (!probe) {
        return -1;
    }
    ur_encoder_free(probe);
    bcur_create_qr_icons(payload, len, type, version, &icons, &num_icons);
    return (int)num_icons;
}

// One plain (not UR) QR code holding 'text', as a single frame, to try the scanner with something that is
// not an air-gap message.  Returns the number of frames (1), or -1.
int qrh_encode_text(const char* text, int version)
{
    drop_icons();
    QRCode code;
    uint8_t* buf = malloc(qrcode_getBufferSize(version));
    if (!buf || qrcode_initText(&code, buf, version, BCUR_QR_ECC, text) != 0) {
        free(buf);
        return -1;
    }
    icons = calloc(1, sizeof(Icon));
    qrcode_toIcon(&code, icons, QR_SCALE_FACTOR[version]);
    num_icons = 1;
    free(buf);
    return 1;
}

// Size of frame i, or -1
int qrh_icon_size(int i, int* width, int* height)
{
    if (i < 0 || (size_t)i >= num_icons) {
        return -1;
    }
    *width = icons[i].width;
    *height = icons[i].height;
    return 0;
}

// The pixels of frame i, one byte each: 1 for a dark module
int qrh_icon_pixels(int i, uint8_t* out)
{
    if (i < 0 || (size_t)i >= num_icons) {
        return -1;
    }
    const size_t n = (size_t)icons[i].width * icons[i].height;
    for (size_t p = 0; p < n; ++p) {
        out[p] = (icons[i].data[p / 32] >> (p % 32)) & 1;
    }
    return 0;
}

// -- decoding: what the device's camera scan reads -----------------------

// Decode the first QR code in an 8-bit grayscale image, as the device does
// (k_quirc over the image, the first symbol that decodes).  Writes the text
// (nul terminated) to 'out'.  Returns its length, or -1 if there is none.
int qrh_decode(const uint8_t* gray, int width, int height, uint8_t* out, size_t cap)
{
    k_quirc_t* q = k_quirc_new();
    if (!q) {
        return -1;
    }
    int ret = -1;
    if (k_quirc_resize(q, width, height) == 0) {
        int w = 0, h = 0;
        uint8_t* image = k_quirc_begin(q, &w, &h);
        memcpy(image, gray, (size_t)width * height);
        k_quirc_end(q, false);
        const int count = k_quirc_count(q);
        for (int i = 0; i < count && ret < 0; ++i) {
            k_quirc_result_t* result = malloc(sizeof(*result));
            if (k_quirc_decode(q, i, result) == K_QUIRC_SUCCESS && result->valid && result->data.payload_len > 0
                && (size_t)result->data.payload_len < cap) {
                memcpy(out, result->data.payload, result->data.payload_len);
                out[result->data.payload_len] = '\0';
                ret = (int)result->data.payload_len;
            }
            free(result);
        }
    }
    k_quirc_destroy(q);
    return ret;
}

// -- UR decoding ---------------------------------------------------------

void* qrh_ur_new(void) { return ur_decoder_new(); }

void qrh_ur_free(void* decoder)
{
    if (decoder) {
        ur_decoder_free(decoder);
    }
}

// Feed one part ('ur:...' text).  Returns the decoder state (0 when complete, 1 while more
// parts are needed, 16 and above for errors).  Case is not significant.
int qrh_ur_receive(void* decoder, const char* part) { return (int)ur_decoder_receive_part(decoder, part); }

// The completed message: copies the CBOR payload to 'out' and the UR type to 'type'.
// Returns the payload length, or -1 if the decoder is not complete.
int qrh_ur_result(void* decoder, uint8_t* out, size_t cap, char* type, size_t type_cap)
{
    if (ur_decoder_get_state(decoder) != UR_DECODER_OK) {
        return -1;
    }
    const ur_result_t* result = ur_decoder_get_result(decoder);
    if (!result || result->cbor_len > cap || strlen(result->type) >= type_cap) {
        return -1;
    }
    memcpy(out, result->cbor_data, result->cbor_len);
    strcpy(type, result->type);
    return (int)result->cbor_len;
}
