#include "files.h"
#include <stdlib.h>
#include "omac.h"

uint64_t get_file_size(FILE* f)
{
    uint64_t size;
    fseek(f, 0, SEEK_SET);
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    return size;
}

uint8_t get_size_pad(uint64_t size) {
    return BLCK_SIZE - (size % BLCK_SIZE);
}

static void set_padding(uint8_t* in_buf, uint8_t pad_size, uint64_t size) {
    in_buf[size] = 0x80;
    uint64_t i;
    for (i = size + 1; i < size + pad_size; i++)
        in_buf[i] = 0x00;
}

/*static int del_padding(uint8_t* in_buf, uint64_t size, uint8_t* pad_size) {
    uint64_t i;
    for (i = size - 1; i >= size - BLCK_SIZE; i--) {
        if (in_buf[i] == 0x00) {
            in_buf[i] = '\0';
        }
        else if (in_buf[i] == 0x80) {
            in_buf[i] = '\0';
            *pad_size = size - i;
            break;
        }
        else {
            printf("Bad padding\n");
            return 2;
        }
    }
    return 0;
}*/
static int del_padding(uint8_t* in_buf, uint64_t size, uint8_t* pad_size) {
    uint64_t i;
    // Ищем 0x80 с конца блока. Если не нашли в последних 16 байтах - это ошибка.
    // Если размер меньше блока, смотрим с конца файла.
    uint64_t start_search = (size >= BLCK_SIZE) ? size - BLCK_SIZE : 0;
    
    for (i = size - 1; (int64_t)i >= (int64_t)start_search; i--) {
        if (in_buf[i] == 0x80) {
            *pad_size = size - i;
            return 0; // Успешно нашли паддинг
        } else if (in_buf[i] != 0x00) {
            // Если встретили не 0x00 до 0x80, значит паддинг нарушен
            printf("Bad padding\n");
            return 2;
        }
    }
    // Если цикл завершился и 0x80 не найден
    printf("Bad padding\n");
    return 2;
}

void ECB_Encrypt_File(FILE* src, FILE* dst, uint8_t* key, uint64_t size, uint8_t mode) {
    GOST_Kuz_Expand_Key_Single(key);
    uint8_t* in_buf = malloc(BUFF_SIZE);
    uint8_t* out_buf = malloc(BUFF_SIZE);
    uint8_t internal[BLCK_SIZE]; // Буфер состояния для Simple_Encrypt

    while (size > 0) {
        if (size > BUFF_SIZE) {
            uint64_t num_blocks = BUFF_SIZE / BLCK_SIZE;
            fread(in_buf, 1, BUFF_SIZE, src);
            
            // Если режим простой (PAD_MODE_1), используем базовый ECB
            if (mode == PAD_MODE_1) {
                ECB_Encrypt(in_buf, out_buf, key, BUFF_SIZE);
            } else {
                Simple_Encrypt(in_buf, out_buf, key, num_blocks, internal);
                // Для промежуточных блоков deinit не вызываем
            }
            
            fwrite(out_buf, 1, BUFF_SIZE, dst);
            size -= BUFF_SIZE;
        }
        else {
            // Обработка последнего блока с дополнением (Padding)
            uint8_t pad_size = get_size_pad(size);
            uint64_t padded_size = size + pad_size;
            uint8_t* pad_buf = malloc(padded_size);
            
            fread(pad_buf, 1, size, src);
            set_padding(pad_buf, pad_size, size);
            
            uint64_t num_blocks = padded_size / BLCK_SIZE;
            uint8_t* out_pad_buf = malloc(padded_size);
            
            Simple_Encrypt(pad_buf, out_pad_buf, key, num_blocks, internal);
            Simple_Encrypt_deinit(pad_buf, out_pad_buf, num_blocks, internal);
            
            fwrite(out_pad_buf, 1, padded_size, dst);
            
            free(pad_buf);
            free(out_pad_buf);
            size = 0;
        }
    }
    // Очистка памяти (требование КС3)
    memset(internal, 0, BLCK_SIZE);
    free(in_buf);
    free(out_buf);
}

void ECB_Decrypt_File(FILE* src, FILE* dst, uint8_t* key, uint64_t size, uint8_t mode) {
    GOST_Kuz_Expand_Key_Single(key);
    uint8_t* in_buf = malloc(BUFF_SIZE);
    uint8_t* out_buf = malloc(BUFF_SIZE);
    uint8_t internal[BLCK_SIZE];

    while (size > 0) {
        if (size > BUFF_SIZE) {
            uint64_t num_blocks = BUFF_SIZE / BLCK_SIZE;
            fread(in_buf, 1, BUFF_SIZE, src);
            
            if (mode == PAD_MODE_1) {
                ECB_Decrypt(in_buf, out_buf, key, BUFF_SIZE);
            } else {
                Simple_Decrypt(in_buf, out_buf, key, num_blocks, internal);
            }
            
            fwrite(out_buf, 1, BUFF_SIZE, dst);
            size -= BUFF_SIZE;
        }
        else {
            uint64_t num_blocks = size / BLCK_SIZE;
            fread(in_buf, 1, size, src);
            
            Simple_Decrypt(in_buf, out_buf, key, num_blocks, internal);
            Simple_Decrypt_deinit(in_buf, out_buf, num_blocks, internal);
            
            uint8_t pad_size = 0;
            // Удаляем дополнение перед записью финального открытого текста
            if (del_padding(out_buf, size, &pad_size) == 0) {
                fwrite(out_buf, 1, size - pad_size, dst);
            }
            size = 0;
        }
    }
    memset(internal, 0, BLCK_SIZE);
    free(in_buf);
    free(out_buf);
}

void OMAC_Encrypt_File(FILE* src, FILE* dst, uint8_t* key, uint64_t size, uint8_t pad_mode) {
    uint8_t* in_buf = malloc(BUFF_SIZE + BLCK_SIZE);
    uint8_t* out_buf = malloc(BUFF_SIZE + BLCK_SIZE);
    uint8_t internal[BLCK_SIZE];
    
    uint8_t omacValue[BLCK_SIZE] = { 0 };
    uint8_t K1[16];
    uint8_t K2[16];
    uint64_t num_blocks;
    
    omac_subkey(key, K1, K2);
    
    do {
        if (size > BUFF_SIZE) {
            num_blocks = BUFF_SIZE / BLCK_SIZE;
            fread(in_buf, 1, BUFF_SIZE, src);
            
            Simple_Encrypt(in_buf, out_buf, key, num_blocks, internal);
            Simple_Encrypt_deinit(in_buf, out_buf, num_blocks, internal);
            
            // --- НАШ ПРАВИЛЬНЫЙ 128-БИТНЫЙ ЦИКЛ OMAC (ВМЕСТО СТАРОЙ ФУНКЦИИ ИЗ MODES.C) ---
           // GOST_Kuz_Expand_Key_Single(key);
            for (uint64_t b = 0; b < num_blocks; b++) {
                for (int i = 0; i < BLCK_SIZE; i++) {
                    omacValue[i] ^= in_buf[b * BLCK_SIZE + i];
                }
                GOST_Kuz_Encrypt(omacValue, omacValue);
            }
            // ------------------------------------------------------------------------------
            
            safe_prefree(in_buf, BUFF_SIZE);
            fwrite(out_buf, 1, BUFF_SIZE, dst);
            size -= BUFF_SIZE;
        } else {
            fread(in_buf, 1, size, src);
            in_buf[size] = '\0';
            uint8_t pad_size = get_size_pad(size);
            set_padding(in_buf, pad_size, size);

            num_blocks = (size + pad_size) / BLCK_SIZE;
            Simple_Encrypt(in_buf, out_buf, key, num_blocks, internal);
            Simple_Encrypt_deinit(in_buf, out_buf, num_blocks, internal);
            fwrite(out_buf, 1, size + pad_size, dst);
            
            uint64_t q = (size + BLCK_SIZE - 1) / BLCK_SIZE; 
            if (q == 0) q = 1; 
            
            // --- НАШ ПРАВИЛЬНЫЙ 128-БИТНЫЙ ЦИКЛ ДЛЯ ОСТАТКА ФАЙЛА ---
           // GOST_Kuz_Expand_Key_Single(key);
            if (q > 1) {
                for (uint64_t b = 0; b < q - 1; b++) {
                    for (int i = 0; i < BLCK_SIZE; i++) {
                        omacValue[i] ^= in_buf[b * BLCK_SIZE + i];
                    }
                    GOST_Kuz_Encrypt(omacValue, omacValue);
                }
            }
            // --------------------------------------------------------
            
            uint8_t last_block[BLCK_SIZE] = { 0 };
            uint64_t last_block_size = size - (q - 1) * BLCK_SIZE;
            memcpy(last_block, in_buf + (q - 1) * BLCK_SIZE, last_block_size);
            
            if (last_block_size < BLCK_SIZE) {
                last_block[last_block_size] = 0x80;
            }
            
            uint8_t* active_key = (last_block_size == BLCK_SIZE) ? K1 : K2;
            
            for (int i = 0; i < BLCK_SIZE; i++) {
                omacValue[i] ^= active_key[i] ^ last_block[i];
            }
            
            GOST_Kuz_Encrypt(omacValue, omacValue);
            fwrite(omacValue, 1, 4, dst); 

            safe_prefree(in_buf, size);
            size = 0;
        }
    } while (size);
    
    free(in_buf);
    free(out_buf);
}


int OMAC_Decrypt_File(FILE* src, FILE* dst, uint8_t* key, uint64_t size, uint8_t pad_mode)
{
    if (size < 4 + BLCK_SIZE || (size - 4) % BLCK_SIZE != 0) {
        printf("Bad ciphertext size\n");
        return 2;
    }

    uint64_t crypt_size = size - 4;
    uint8_t tag[4];
    fseek(src, (long)crypt_size, SEEK_SET);
    if (fread(tag, 1, 4, src) != 4) {
        return 2;
    }
    fseek(src, 0, SEEK_SET);

    uint8_t* in_buf = malloc(BUFF_SIZE + BLCK_SIZE);
    uint8_t* out_buf = malloc(BUFF_SIZE + BLCK_SIZE);
    if (in_buf == NULL || out_buf == NULL) {
        free(in_buf);
        free(out_buf);
        return 2;
    }

    uint8_t omacValue[BLCK_SIZE] = { 0 };
    uint8_t K1[16];
    uint8_t K2[16];
    omac_subkey(key, K1, K2);

    FILE* sink = dst;
    FILE* verified = NULL;
    if (crypt_size > BUFF_SIZE + BLCK_SIZE) {
        verified = tmpfile();
        if (verified == NULL) {
            free(in_buf);
            free(out_buf);
            return 2;
        }
        sink = verified;
    }

    uint64_t left = crypt_size;
    int result = 0;

    while (left > BUFF_SIZE + BLCK_SIZE) {
        if (fread(in_buf, 1, BUFF_SIZE, src) != BUFF_SIZE) {
            result = 2;
            break;
        }
        ECB_Decrypt(in_buf, out_buf, key, BUFF_SIZE);
        for (uint64_t b = 0; b < BUFF_SIZE / BLCK_SIZE; b++) {
            for (int i = 0; i < BLCK_SIZE; i++) {
                omacValue[i] ^= out_buf[b * BLCK_SIZE + i];
            }
            GOST_Kuz_Encrypt(omacValue, omacValue);
        }
        fwrite(out_buf, 1, BUFF_SIZE, sink);
        safe_prefree(in_buf, BUFF_SIZE);
        left -= BUFF_SIZE;
    }

    if (result == 0) {
        if (fread(in_buf, 1, left, src) != left) {
            result = 2;
        }
        else {
            ECB_Decrypt(in_buf, out_buf, key, left);

            uint8_t pad_size;
            if (del_padding(out_buf, left, &pad_size)) {
                result = 2;
            }
            else {
                uint64_t plain_size = left - pad_size;

                uint64_t q = (plain_size + BLCK_SIZE - 1) / BLCK_SIZE;
                if (q == 0) q = 1;
                for (uint64_t b = 0; b + 1 < q; b++) {
                    for (int i = 0; i < BLCK_SIZE; i++) {
                        omacValue[i] ^= out_buf[b * BLCK_SIZE + i];
                    }
                    GOST_Kuz_Encrypt(omacValue, omacValue);
                }

                uint8_t last_block[BLCK_SIZE] = { 0 };
                uint64_t last_block_size = plain_size - (q - 1) * BLCK_SIZE;
                memcpy(last_block, out_buf + (q - 1) * BLCK_SIZE, last_block_size);
                if (last_block_size < BLCK_SIZE) {
                    last_block[last_block_size] = 0x80;
                }
                uint8_t* active_key = (last_block_size == BLCK_SIZE) ? K1 : K2;
                for (int i = 0; i < BLCK_SIZE; i++) {
                    omacValue[i] ^= active_key[i] ^ last_block[i];
                }
                GOST_Kuz_Encrypt(omacValue, omacValue);

                if (memcmp(omacValue, tag, 4) != 0) {
                    result = 1;
                }
                else {
                    fwrite(out_buf, 1, plain_size, sink);
                }
            }
        }
    }

    if (result == 0 && verified != NULL) {
        rewind(verified);
        size_t was_read;
        while ((was_read = fread(out_buf, 1, BUFF_SIZE + BLCK_SIZE, verified)) > 0) {
            if (fwrite(out_buf, 1, was_read, dst) != was_read) {
                result = 2;
            }
        }
    }
    if (verified != NULL) {
        fclose(verified);
    }

    safe_prefree(in_buf, BUFF_SIZE);
    safe_prefree(out_buf, BUFF_SIZE);
    free(in_buf);
    free(out_buf);
    return result;
}

void get_all_hashed_auth_keys(FILE* auth_keys, hashed_auth_key* all_hashed_auth_keys, uint64_t count) {
    uint64_t i = 0;
    for (i = 0; i < count; i++) {
        fread(&all_hashed_auth_keys[i].login, MAX_LOGIN_SIZE+1, 1, auth_keys);
        all_hashed_auth_keys[i].login[MAX_LOGIN_SIZE] = '\0';
        fread(&all_hashed_auth_keys[i].role, 1, 1, auth_keys);
        fread(&all_hashed_auth_keys[i].salt, SALT_SIZE, 1, auth_keys);
        all_hashed_auth_keys[i].salt[SALT_SIZE] = '\0';
        fread(&all_hashed_auth_keys[i].hash, HASH_SIZE, 1, auth_keys);
        all_hashed_auth_keys[i].hash[HASH_SIZE] = '\0';
    }
}
