/*
 * wuffs_shim.c — Minimal zero-heap-allocation FFI boundary around google/wuffs v0.4.
 *
 * Security invariants:
 * - Zero malloc/calloc/realloc/free calls anywhere in this shim.
 * - Zero filesystem or network syscalls (Wuffs zero-capability design).
 * - Caller provides a bounded decoder scratch buffer and bounded workbuf;
 *   every dimension, pixel-count, and stride multiplication is overflow-checked.
 */

#define WUFFS_IMPLEMENTATION
#define WUFFS_CONFIG__MODULES
#define WUFFS_CONFIG__MODULE__BASE
#define WUFFS_CONFIG__MODULE__ADLER32
#define WUFFS_CONFIG__MODULE__CRC32
#define WUFFS_CONFIG__MODULE__DEFLATE
#define WUFFS_CONFIG__MODULE__ZLIB
#define WUFFS_CONFIG__MODULE__LZW
#define WUFFS_CONFIG__MODULE__VP8
#define WUFFS_CONFIG__MODULE__PNG
#define WUFFS_CONFIG__MODULE__JPEG
#define WUFFS_CONFIG__MODULE__WEBP
#define WUFFS_CONFIG__MODULE__GIF

#include "wuffs-v0.4.c"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define SION_FMT_UNKNOWN 0u
#define SION_FMT_PNG     1u
#define SION_FMT_JPEG    2u
#define SION_FMT_WEBP    3u
#define SION_FMT_GIF     4u

#define SION_OK                0
#define SION_ERR_BAD_ARG      -1
#define SION_ERR_UNSUPPORTED  -2
#define SION_ERR_DECODE       -3
#define SION_ERR_BOUNDS       -4
#define SION_ERR_WORKBUF      -5

static uint32_t detect_fmt(const uint8_t* data, size_t len) {
    if (len >= 8 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E &&
        data[3] == 0x47 && data[4] == 0x0D && data[5] == 0x0A &&
        data[6] == 0x1A && data[7] == 0x0A) {
        return SION_FMT_PNG;
    }
    if (len >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) {
        return SION_FMT_JPEG;
    }
    if (len >= 12 && memcmp(data, "RIFF", 4) == 0 && memcmp(data + 8, "WEBP", 4) == 0) {
        return SION_FMT_WEBP;
    }
    if (len >= 6 && (memcmp(data, "GIF87a", 6) == 0 || memcmp(data, "GIF89a", 6) == 0)) {
        return SION_FMT_GIF;
    }
    return SION_FMT_UNKNOWN;
}

static size_t max_sz(size_t a, size_t b) { return (a > b) ? a : b; }

size_t sion_wuffs_decoder_scratch_size(void) {
    size_t s = sizeof(wuffs_png__decoder);
    s = max_sz(s, sizeof(wuffs_jpeg__decoder));
    s = max_sz(s, sizeof(wuffs_webp__decoder));
    s = max_sz(s, sizeof(wuffs_gif__decoder));
    /* Pad by 16 bytes for strict alignment safety. */
    return s + 16;
}

static wuffs_base__image_decoder* init_decoder(
    uint32_t fmt,
    uint8_t* scratch,
    size_t scratch_cap
) {
    /* Align scratch upward to 16 bytes and deduct padding from scratch_cap. */
    uintptr_t addr = (uintptr_t)scratch;
    size_t pad = (16u - (size_t)(addr & 15u)) & 15u;
    if (pad > scratch_cap) return NULL;
    scratch += pad;
    scratch_cap -= pad;

    wuffs_base__status st;
    if (fmt == SION_FMT_PNG) {
        if (scratch_cap < sizeof(wuffs_png__decoder)) return NULL;
        wuffs_png__decoder* d = (wuffs_png__decoder*)scratch;
        st = wuffs_png__decoder__initialize(d, sizeof(*d), WUFFS_VERSION, WUFFS_INITIALIZE__DEFAULT_OPTIONS);
        return wuffs_base__status__is_ok(&st) ? wuffs_png__decoder__upcast_as__wuffs_base__image_decoder(d) : NULL;
    }
    if (fmt == SION_FMT_JPEG) {
        if (scratch_cap < sizeof(wuffs_jpeg__decoder)) return NULL;
        wuffs_jpeg__decoder* d = (wuffs_jpeg__decoder*)scratch;
        st = wuffs_jpeg__decoder__initialize(d, sizeof(*d), WUFFS_VERSION, WUFFS_INITIALIZE__DEFAULT_OPTIONS);
        return wuffs_base__status__is_ok(&st) ? wuffs_jpeg__decoder__upcast_as__wuffs_base__image_decoder(d) : NULL;
    }
    if (fmt == SION_FMT_WEBP) {
        if (scratch_cap < sizeof(wuffs_webp__decoder)) return NULL;
        wuffs_webp__decoder* d = (wuffs_webp__decoder*)scratch;
        st = wuffs_webp__decoder__initialize(d, sizeof(*d), WUFFS_VERSION, WUFFS_INITIALIZE__DEFAULT_OPTIONS);
        return wuffs_base__status__is_ok(&st) ? wuffs_webp__decoder__upcast_as__wuffs_base__image_decoder(d) : NULL;
    }
    if (fmt == SION_FMT_GIF) {
        if (scratch_cap < sizeof(wuffs_gif__decoder)) return NULL;
        wuffs_gif__decoder* d = (wuffs_gif__decoder*)scratch;
        st = wuffs_gif__decoder__initialize(d, sizeof(*d), WUFFS_VERSION, WUFFS_INITIALIZE__DEFAULT_OPTIONS);
        return wuffs_base__status__is_ok(&st) ? wuffs_gif__decoder__upcast_as__wuffs_base__image_decoder(d) : NULL;
    }
    return NULL;
}

int sion_wuffs_probe_image(
    const uint8_t* data,
    size_t len,
    uint8_t* scratch,
    size_t scratch_cap,
    uint32_t* out_fmt,
    uint32_t* out_w,
    uint32_t* out_h
) {
    if (!data || !scratch || !out_fmt || !out_w || !out_h || len == 0) {
        return SION_ERR_BAD_ARG;
    }
    uint32_t fmt = detect_fmt(data, len);
    if (fmt == SION_FMT_UNKNOWN) {
        return SION_ERR_UNSUPPORTED;
    }
    wuffs_base__image_decoder* dec = init_decoder(fmt, scratch, scratch_cap);
    if (!dec) {
        return SION_ERR_DECODE;
    }
    wuffs_base__io_buffer src = wuffs_base__ptr_u8__reader((uint8_t*)data, len, true);
    wuffs_base__image_config ic = wuffs_base__null_image_config();
    wuffs_base__status st = wuffs_base__image_decoder__decode_image_config(dec, &ic, &src);
    if (!wuffs_base__status__is_ok(&st)) {
        return SION_ERR_DECODE;
    }
    uint32_t w = wuffs_base__pixel_config__width(&ic.pixcfg);
    uint32_t h = wuffs_base__pixel_config__height(&ic.pixcfg);
    if (w == 0 || h == 0) {
        return SION_ERR_DECODE;
    }
    *out_fmt = fmt;
    *out_w = w;
    *out_h = h;
    return SION_OK;
}

int sion_wuffs_decode_rgba(
    const uint8_t* data,
    size_t len,
    uint8_t* scratch,
    size_t scratch_cap,
    uint32_t max_w,
    uint32_t max_h,
    uint64_t max_pixels,
    uint8_t* out_rgba,
    size_t out_cap,
    uint8_t* workbuf,
    size_t workbuf_cap,
    uint32_t* out_fmt,
    uint32_t* out_w,
    uint32_t* out_h
) {
    if (!data || !scratch || !out_rgba || !workbuf || !out_fmt || !out_w || !out_h || len == 0) {
        return SION_ERR_BAD_ARG;
    }
    uint32_t fmt = detect_fmt(data, len);
    if (fmt == SION_FMT_UNKNOWN) {
        return SION_ERR_UNSUPPORTED;
    }
    wuffs_base__image_decoder* dec = init_decoder(fmt, scratch, scratch_cap);
    if (!dec) {
        return SION_ERR_DECODE;
    }
    wuffs_base__io_buffer src = wuffs_base__ptr_u8__reader((uint8_t*)data, len, true);
    wuffs_base__image_config ic = wuffs_base__null_image_config();
    wuffs_base__status st = wuffs_base__image_decoder__decode_image_config(dec, &ic, &src);
    if (!wuffs_base__status__is_ok(&st)) {
        return SION_ERR_DECODE;
    }
    uint32_t w = wuffs_base__pixel_config__width(&ic.pixcfg);
    uint32_t h = wuffs_base__pixel_config__height(&ic.pixcfg);
    if (w == 0 || h == 0) {
        return SION_ERR_DECODE;
    }
    uint64_t pixels = (uint64_t)w * (uint64_t)h;
    if (w > max_w || h > max_h || pixels > max_pixels) {
        return SION_ERR_BOUNDS;
    }
    if (pixels > UINT64_MAX / 4u || pixels > (uint64_t)SIZE_MAX / 4u) {
        return SION_ERR_BOUNDS;
    }
    uint64_t need_bytes = pixels * 4u;
    if (need_bytes > (uint64_t)out_cap) {
        return SION_ERR_BOUNDS;
    }
    wuffs_base__range_ii_u64 wb_range = wuffs_base__image_decoder__workbuf_len(dec);
    if (wb_range.min_incl > wb_range.max_incl || wb_range.min_incl > (uint64_t)workbuf_cap) {
        return SION_ERR_WORKBUF;
    }
    wuffs_base__pixel_config__set(
        &ic.pixcfg,
        WUFFS_BASE__PIXEL_FORMAT__RGBA_NONPREMUL,
        WUFFS_BASE__PIXEL_SUBSAMPLING__NONE,
        w,
        h
    );
    wuffs_base__pixel_buffer pb = wuffs_base__null_pixel_buffer();
    st = wuffs_base__pixel_buffer__set_from_slice(
        &pb,
        &ic.pixcfg,
        wuffs_base__make_slice_u8(out_rgba, (size_t)need_bytes)
    );
    if (!wuffs_base__status__is_ok(&st)) {
        return SION_ERR_DECODE;
    }
    wuffs_base__frame_config fc = wuffs_base__null_frame_config();
    st = wuffs_base__image_decoder__decode_frame_config(dec, &fc, &src);
    if (!wuffs_base__status__is_ok(&st)) {
        return SION_ERR_DECODE;
    }
    wuffs_base__slice_u8 wb = wuffs_base__make_slice_u8(workbuf, workbuf_cap);
    st = wuffs_base__image_decoder__decode_frame(dec, &pb, &src, WUFFS_BASE__PIXEL_BLEND__SRC, wb, NULL);
    if (!wuffs_base__status__is_ok(&st)) {
        return SION_ERR_DECODE;
    }
    *out_fmt = fmt;
    *out_w = w;
    *out_h = h;
    return SION_OK;
}
