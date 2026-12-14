#include "stribog.h"
#include "stribog_data.h"
#include <string.h>

static void addmod512(uint8_t* dst, const uint8_t* src, const uint8_t* add) {
    int i;
    uint16_t overrun = 0;
    for (i = BLOCK_SIZE_STREEBOG - 1; i >= 0; i--) {
        overrun = src[i] + add[i] + (overrun >> 8);
        dst[i] = (uint8_t)overrun;
    }
}

static void addmod512_u32(uint8_t* dst, const uint8_t* src, uint32_t add) {
    int i;
    for (i = BLOCK_SIZE_STREEBOG - 1; i >= 0; i--) {
        add = (uint32_t)src[i] + add;
        dst[i] = (uint8_t)add;
        add >>= 8;
    }
}

static void xor512(uint8_t* dst, const uint8_t* a, const uint8_t* b) {
    for (int i = 0; i < BLOCK_SIZE_STREEBOG; i++) {
        dst[i] = a[i] ^ b[i];
    }
}

static void S_trans(uint8_t* vect) {
    for (int i = 0; i < BLOCK_SIZE_STREEBOG; i++) {
        vect[i] = sbox[vect[i]];
    }
}

static void LP_trans(uint8_t* vect) {
    uint8_t tmp[BLOCK_SIZE_STREEBOG];
    memcpy(tmp, vect, BLOCK_SIZE_STREEBOG);
    
    uint64_t c;
    for (int i = 0; i < 8; i++) {
        c = 0;
        for (int j = 0; j < 8; j++) {
            for (int k = 0; k < 8; k++) {
                if (tmp[j * 8 + i] & (0x80 >> k)) {
                    c ^= A[j * 8 + k];
                }
            }
        }
        for (int j = 0; j < 8; j++) {
            vect[i * 8 + j] = (uint8_t)(c >> ((7 - j) * 8));
        }
    }
}

static void E_trans(uint8_t* dst, const uint8_t* k, const uint8_t* m) {
    uint8_t K[BLOCK_SIZE_STREEBOG];
    memcpy(K, k, BLOCK_SIZE_STREEBOG);

    xor512(dst, K, m);

    for (int i = 1; i < 13; i++) {
        S_trans(dst);
        LP_trans(dst);

        xor512(K, K, C[i - 1]);
        S_trans(K);
        LP_trans(K);

        xor512(dst, K, dst);
    }
}

static void g_N(uint8_t* h, const uint8_t* N, const uint8_t* m) {
    uint8_t hash[BLOCK_SIZE_STREEBOG];
    memcpy(hash, h, BLOCK_SIZE_STREEBOG);

    xor512(h, h, N);
    S_trans(h);
    LP_trans(h);
    E_trans(h, h, m);

    xor512(h, h, hash);
    xor512(h, h, m);
}

static void g_0(uint8_t* h, const uint8_t* m) {
    uint8_t hash[BLOCK_SIZE_STREEBOG];
    memcpy(hash, h, BLOCK_SIZE_STREEBOG);

    S_trans(h);
    LP_trans(h);
    E_trans(h, h, m);

    xor512(h, h, hash);
    xor512(h, h, m);
}

/* --- Публичный API с инкапсулированным реверсом --- */

void streebog_init(stribog_ctx_t* ctx, uint8_t size_mode) {
    memset(ctx->N, 0x00, BLOCK_SIZE_STREEBOG);
    memset(ctx->S, 0x00, BLOCK_SIZE_STREEBOG);
    ctx->buf_size = 0;
    ctx->size = size_mode;

    if (ctx->size == HASH512) {
        memcpy(ctx->h, iv512, BLOCK_SIZE_STREEBOG);
    } else {
        memcpy(ctx->h, iv256, BLOCK_SIZE_STREEBOG);
    }
}

void streebog_update(stribog_ctx_t* ctx, const uint8_t* message, size_t len) {
    size_t i = 0;
    while (len > 0) {
        size_t to_copy = BLOCK_SIZE_STREEBOG - ctx->buf_size;
        if (to_copy > len) to_copy = len;
        
        memcpy(ctx->buffer + ctx->buf_size, message + i, to_copy);
        ctx->buf_size += to_copy;
        i += to_copy;
        len -= to_copy;

        if (ctx->buf_size == BLOCK_SIZE_STREEBOG) {
            uint8_t m[BLOCK_SIZE_STREEBOG];
            // Тайный разворот блока для Big-Endian математики!
            for (int j = 0; j < BLOCK_SIZE_STREEBOG; j++) {
                m[j] = ctx->buffer[BLOCK_SIZE_STREEBOG - 1 - j];
            }
            g_N(ctx->h, ctx->N, m);
            addmod512_u32(ctx->N, ctx->N, 512);
            addmod512(ctx->S, ctx->S, m);
            ctx->buf_size = 0;
        }
    }
}

void streebog_final(stribog_ctx_t* ctx, uint8_t* out_buffer) {
    uint8_t m[BLOCK_SIZE_STREEBOG];
    
    // Правильный математический ГОСТ-паддинг
    ctx->buffer[ctx->buf_size] = 0x01;
    for (size_t j = ctx->buf_size + 1; j < BLOCK_SIZE_STREEBOG; j++) {
        ctx->buffer[j] = 0x00;
    }

    // Тайный разворот финального блока
    for (int j = 0; j < BLOCK_SIZE_STREEBOG; j++) {
        m[j] = ctx->buffer[BLOCK_SIZE_STREEBOG - 1 - j];
    }

    g_N(ctx->h, ctx->N, m);
    addmod512_u32(ctx->N, ctx->N, (uint32_t)(ctx->buf_size * 8));
    addmod512(ctx->S, ctx->S, m);

    g_0(ctx->h, ctx->N);
    g_0(ctx->h, ctx->S);

    // Возвращаем результат, разворачивая его обратно в нормальный Little-Endian
    if (ctx->size == HASH512) {
        for (int j = 0; j < OUTPUT_SIZE_512; j++) {
            out_buffer[j] = ctx->h[BLOCK_SIZE_STREEBOG - 1 - j];
        }
    } else {
        for (int j = 0; j < OUTPUT_SIZE_256; j++) {
            out_buffer[j] = ctx->h[OUTPUT_SIZE_256 - 1 - j];
        }
    }
}