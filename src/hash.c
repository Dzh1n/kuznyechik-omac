#include "files.h"
#include <stdlib.h>
#include "stribog.h"

uint8_t* streebog(uint8_t* message, uint64_t len) {
    uint8_t* hash = (uint8_t*)malloc(OUTPUT_SIZE_256);
    if (hash == NULL) {
        return NULL;
    }

    stribog_ctx_t ctx;
    streebog_init(&ctx, HASH256);
    streebog_update(&ctx, message, (size_t)len);
    streebog_final(&ctx, hash);
    return hash;
}

uint8_t* streebog_main(uint8_t* message, uint64_t message_len, uint8_t* salt) {
    uint8_t* hash = (uint8_t*)malloc(OUTPUT_SIZE_256);
    if (hash == NULL) {
        return NULL;
    }

    stribog_ctx_t ctx;
    streebog_init(&ctx, HASH256);
    streebog_update(&ctx, message, (size_t)message_len);
    streebog_update(&ctx, salt, SALT_SIZE);
    streebog_final(&ctx, hash);
    return hash;
}
