#ifndef STRIBOG_H
#define STRIBOG_H

#include <stdint.h>
#include <stddef.h>

#define BLOCK_SIZE_STREEBOG 64
#define OUTPUT_SIZE_512     64
#define OUTPUT_SIZE_256     32

#define HASH256 0
#define HASH512 1

typedef struct {
    uint8_t h[BLOCK_SIZE_STREEBOG];
    uint8_t N[BLOCK_SIZE_STREEBOG];
    uint8_t S[BLOCK_SIZE_STREEBOG];
    
    // Внутренний буфер для накопления данных
    uint8_t buffer[BLOCK_SIZE_STREEBOG];
    size_t buf_size;                     
    
    uint8_t size; 
} stribog_ctx_t;

void streebog_init(stribog_ctx_t* ctx, uint8_t size_mode);
void streebog_update(stribog_ctx_t* ctx, const uint8_t* message, size_t len);
void streebog_final(stribog_ctx_t* ctx, uint8_t* out_buffer);

#endif // STRIBOG_H