#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/types.h>
#ifdef _WIN32
#include <direct.h>
#endif

#include "actions.h"
#include "auth.h"
#include "random.h"

int main(int argc, char* argv[]) {
    if (argc < 2) {
        printf("Usage: %s <username>\n", argv[0]);
        printf("Example: %s admin\n", argv[0]);
        return 1;
    }

    char* username = argv[1];
    if (strlen(username) > MAX_LOGIN_SIZE) {
        printf("Error: Username too long (max %d chars)\n", MAX_LOGIN_SIZE);
        return 1;
    }

    char token_name[256];
    snprintf(token_name, sizeof(token_name), "data/%s_token.bin", username);

#ifdef _WIN32
    _mkdir("data");
#else
    mkdir("data", 0755);
#endif

    // 1. Формируем логин с паддингом (16 байт)
    uint8_t token_data[AUTH_KEY_TRUE_SIZE + 1];
    uint8_t padded_login[MAX_LOGIN_SIZE + 2];

    pad_login((uint8_t*)username, padded_login);
    memcpy(token_data, padded_login, 16);

    // 2. Генерируем криптографически стойкий мастер-ключ KEK (32 байта)
    if (random_bytes(token_data + 16, AUTH_KEY_SIZE)) {
        printf("Error: system RNG is unavailable\n");
        return 1;
    }

    // 3. Добавляем метку времени (10 байт)
    time_t cur_time = time(NULL);
    snprintf((char*)(token_data + 48), 11, "%010ld", (long)cur_time);

    // 4. Создаем сам файл токена
    FILE* token = fopen(token_name, "wb");
    if (!token) {
        printf("Error: Cannot create file %s\n", token_name);
        return 1;
    }
    fwrite(token_data, 1, 58, token);
    fclose(token);

    safe_prefree(token_data, sizeof(token_data));

    printf("SUCCESS: Master token for '%s' generated -> %s\n", username, token_name);
    return 0;
}
