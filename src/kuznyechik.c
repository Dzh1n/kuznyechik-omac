#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define BLOCK_SIZE 16

// --- Таблицы нелинейных преобразований ---
static const uint8_t Pi[256] = {
    0xFC, 0xEE, 0xDD, 0x11, 0xCF, 0x6E, 0x31, 0x16, 0xFB, 0xC4, 0xFA, 0xDA, 0x23, 0xC5, 0x04, 0x4D,
    0xE9, 0x77, 0xF0, 0xDB, 0x93, 0x2E, 0x99, 0xBA, 0x17, 0x36, 0xF1, 0xBB, 0x14, 0xCD, 0x5F, 0xC1,
    0xF9, 0x18, 0x65, 0x5A, 0xE2, 0x5C, 0xEF, 0x21, 0x81, 0x1C, 0x3C, 0x42, 0x8B, 0x01, 0x8E, 0x4F,
    0x05, 0x84, 0x02, 0xAE, 0xE3, 0x6A, 0x8F, 0xA0, 0x06, 0x0B, 0xED, 0x98, 0x7F, 0xD4, 0xD3, 0x1F,
    0xEB, 0x34, 0x2C, 0x51, 0xEA, 0xC8, 0x48, 0xAB, 0xF2, 0x2A, 0x68, 0xA2, 0xFD, 0x3A, 0xCE, 0xCC,
    0xB5, 0x70, 0x0E, 0x56, 0x08, 0x0C, 0x76, 0x12, 0xBF, 0x72, 0x13, 0x47, 0x9C, 0xB7, 0x5D, 0x87,
    0x15, 0xA1, 0x96, 0x29, 0x10, 0x7B, 0x9A, 0xC7, 0xF3, 0x91, 0x78, 0x6F, 0x9D, 0x9E, 0xB2, 0xB1,
    0x32, 0x75, 0x19, 0x3D, 0xFF, 0x35, 0x8A, 0x7E, 0x6D, 0x54, 0xC6, 0x80, 0xC3, 0xBD, 0x0D, 0x57,
    0xDF, 0xF5, 0x24, 0xA9, 0x3E, 0xA8, 0x43, 0xC9, 0xD7, 0x79, 0xD6, 0xF6, 0x7C, 0x22, 0xB9, 0x03,
    0xE0, 0x0F, 0xEC, 0xDE, 0x7A, 0x94, 0xB0, 0xBC, 0xDC, 0xE8, 0x28, 0x50, 0x4E, 0x33, 0x0A, 0x4A,
    0xA7, 0x97, 0x60, 0x73, 0x1E, 0x00, 0x62, 0x44, 0x1A, 0xB8, 0x38, 0x82, 0x64, 0x9F, 0x26, 0x41,
    0xAD, 0x45, 0x46, 0x92, 0x27, 0x5E, 0x55, 0x2F, 0x8C, 0xA3, 0xA5, 0x7D, 0x69, 0xD5, 0x95, 0x3B,
    0x07, 0x58, 0xB3, 0x40, 0x86, 0xAC, 0x1D, 0xF7, 0x30, 0x37, 0x6B, 0xE4, 0x88, 0xD9, 0xE7, 0x89,
    0xE1, 0x1B, 0x83, 0x49, 0x4C, 0x3F, 0xF8, 0xFE, 0x8D, 0x53, 0xAA, 0x90, 0xCA, 0xD8, 0x85, 0x61,
    0x20, 0x71, 0x67, 0xA4, 0x2D, 0x2B, 0x09, 0x5B, 0xCB, 0x9B, 0x25, 0xD0, 0xBE, 0xE5, 0x6C, 0x52,
    0x59, 0xA6, 0x74, 0xD2, 0xE6, 0xF4, 0xB4, 0xC0, 0xD1, 0x66, 0xAF, 0xC2, 0x39, 0x4B, 0x63, 0xB6
};

static const uint8_t reverse_Pi[256] = {
    0xA5, 0x2D, 0x32, 0x8F, 0x0E, 0x30, 0x38, 0xC0, 0x54, 0xE6, 0x9E, 0x39, 0x55, 0x7E, 0x52, 0x91,
    0x64, 0x03, 0x57, 0x5A, 0x1C, 0x60, 0x07, 0x18, 0x21, 0x72, 0xA8, 0xD1, 0x29, 0xC6, 0xA4, 0x3F,
    0xE0, 0x27, 0x8D, 0x0C, 0x82, 0xEA, 0xAE, 0xB4, 0x9A, 0x63, 0x49, 0xE5, 0x42, 0xE4, 0x15, 0xB7,
    0xC8, 0x06, 0x70, 0x9D, 0x41, 0x75, 0x19, 0xC9, 0xAA, 0xFC, 0x4D, 0xBF, 0x2A, 0x73, 0x84, 0xD5,
    0xC3, 0xAF, 0x2B, 0x86, 0xA7, 0xB1, 0xB2, 0x5B, 0x46, 0xD3, 0x9F, 0xFD, 0xD4, 0x0F, 0x9C, 0x2F,
    0x9B, 0x43, 0xEF, 0xD9, 0x79, 0xB6, 0x53, 0x7F, 0xC1, 0xF0, 0x23, 0xE7, 0x25, 0x5E, 0xB5, 0x1E,
    0xA2, 0xDF, 0xA6, 0xFE, 0xAC, 0x22, 0xF9, 0xE2, 0x4A, 0xBC, 0x35, 0xCA, 0xEE, 0x78, 0x05, 0x6B,
    0x51, 0xE1, 0x59, 0xA3, 0xF2, 0x71, 0x56, 0x11, 0x6A, 0x89, 0x94, 0x65, 0x8C, 0xBB, 0x77, 0x3C,
    0x7B, 0x28, 0xAB, 0xD2, 0x31, 0xDE, 0xC4, 0x5F, 0xCC, 0xCF, 0x76, 0x2C, 0xB8, 0xD8, 0x2E, 0x36,
    0xDB, 0x69, 0xB3, 0x14, 0x95, 0xBE, 0x62, 0xA1, 0x3B, 0x16, 0x66, 0xE9, 0x5C, 0x6C, 0x6D, 0xAD,
    0x37, 0x61, 0x4B, 0xB9, 0xE3, 0xBA, 0xF1, 0xA0, 0x85, 0x83, 0xDA, 0x47, 0xC5, 0xB0, 0x33, 0xFA,
    0x96, 0x6F, 0x6E, 0xC2, 0xF6, 0x50, 0xFF, 0x5D, 0xA9, 0x8E, 0x17, 0x1B, 0x97, 0x7D, 0xEC, 0x58,
    0xF7, 0x1F, 0xFB, 0x7C, 0x09, 0x0D, 0x7A, 0x67, 0x45, 0x87, 0xDC, 0xE8, 0x4F, 0x1D, 0x4E, 0x04,
    0xEB, 0xF8, 0xF3, 0x3E, 0x3D, 0xBD, 0x8A, 0x88, 0xDD, 0xCD, 0x0B, 0x13, 0x98, 0x02, 0x93, 0x80,
    0x90, 0xD0, 0x24, 0x34, 0xCB, 0xED, 0xF4, 0xCE, 0x99, 0x10, 0x44, 0x40, 0x92, 0x3A, 0x01, 0x26,
    0x12, 0x1A, 0x48, 0x68, 0xF5, 0x81, 0x8B, 0xC7, 0xD6, 0x20, 0x0A, 0x08, 0x00, 0x4C, 0xD7, 0x74
};

static const uint8_t l_vec[16] = {
    148, 32, 133, 16, 194, 192, 1, 251, 1, 192, 194, 16, 133, 32, 148, 1
};

static uint8_t iter_C[32][16];
static uint8_t iter_key[10][16];

static uint8_t L_table[16][256];
static int is_L_table_init = 0;

// --- Базовая Математика Кузнечика ---
static uint8_t GOST_Kuz_GF_mul(uint8_t a, uint8_t b) {
    uint8_t p = 0, hi_bit;
    for (int i = 0; i < 8; i++) {
        if (b & 1) p ^= a;
        hi_bit = a & 0x80;
        a <<= 1;
        if (hi_bit) a ^= 0xC3;
        b >>= 1;
    }
    return p;
}

void init_L_table() {
    if (is_L_table_init) return; // Защита от повторного вызова
    for (int i = 0; i < 16; i++) {
        for (int x = 0; x < 256; x++) {
            // Предвычисляем все возможные умножения Галуа
            L_table[i][x] = GOST_Kuz_GF_mul((uint8_t)x, l_vec[i]); 
        }
    }
    is_L_table_init = 1;
}

static void GOST_Kuz_X(const uint8_t* a, const uint8_t* b, uint8_t* c) {
    for (int i = 0; i < BLOCK_SIZE; i++) c[i] = a[i] ^ b[i];
}

static void GOST_Kuz_S(const uint8_t* in_data, uint8_t* out_data) {
    for (int i = 0; i < BLOCK_SIZE; i++) out_data[i] = Pi[in_data[i]];
}

static void GOST_Kuz_reverse_S(const uint8_t* in_data, uint8_t* out_data) {
    for (int i = 0; i < BLOCK_SIZE; i++) out_data[i] = reverse_Pi[in_data[i]];
}
/*
static void GOST_Kuz_R(uint8_t* state) {
    uint8_t a_15 = 0;
    for (int i = 0; i < 16; i++) a_15 ^= L_table[i][state[i]];
   (&state[1], &state[0], 15);
    state[0] = a_15;
}

static void GOST_Kuz_reverse_R(uint8_t* state) {
    uint8_t a_0 = state[0];
    memmove(&state[0], &state[1], 15);
    for (int i = 0; i < 15; i++) a_0 ^= L_table[i][state[i]];
    state[15] = a_0;
}
*/
static void GOST_Kuz_L(uint8_t* state) {
    uint8_t buf[32];
    // Копируем состояние во вторую половину буфера
    memcpy(buf + 16, state, 16);

    // Эмулируем 16 сдвигов виртуально (ответы пишем справа налево)
    for (int j = 15; j >= 0; j--) {
        uint8_t a = 0;
        for (int i = 0; i < 16; i++) {
            a ^= L_table[i][buf[j + 1 + i]];
        }
        buf[j] = a;
    }
    // Забираем готовый 16-байтный блок из начала буфера
    memcpy(state, buf, 16);
}

// Полностью переписанное обратное L-преобразование (Без memmove и без функции reverse_R)
static void GOST_Kuz_reverse_L(uint8_t* state) {
    uint8_t buf[32];
    // Копируем состояние в первую половину буфера
    memcpy(buf, state, 16);

    // Эмулируем 16 сдвигов виртуально (ответы пишем слева направо)
    for (int j = 0; j < 16; j++) {
        uint8_t a = buf[j];
        for (int i = 0; i < 15; i++) {
            a ^= L_table[i][buf[j + 1 + i]];
        }
        buf[j + 16] = a;
    }
    // Забираем готовый блок с конца буфера
    memcpy(state, buf + 16, 16);
}

static int is_C_init = 0;

static void GOST_Kuz_Get_C() {
    if (is_C_init) return; 
    uint8_t iter_num[32][16];
    memset(iter_num, 0, sizeof(iter_num));
    for (int i = 0; i < 32; i++) {
        iter_num[i][15] = (uint8_t)(i + 1);
        memcpy(iter_C[i], iter_num[i], 16);
        GOST_Kuz_L(iter_C[i]);
    }

    is_C_init = 1;
}

static void GOST_Kuz_F(const uint8_t* in_key_1, const uint8_t* in_key_2, const uint8_t* iter_const, uint8_t* out_key_1, uint8_t* out_key_2) {
    uint8_t internal[16];
    memcpy(out_key_2, in_key_1, 16);
    GOST_Kuz_X(in_key_1, iter_const, internal);
    GOST_Kuz_S(internal, internal);
    GOST_Kuz_L(internal);
    GOST_Kuz_X(internal, in_key_2, out_key_1);
}

void GOST_Kuz_Expand_Key(const uint8_t* key_1, const uint8_t* key_2) {
    uint8_t iter1[16], iter2[16], iter3[16], iter4[16];
    GOST_Kuz_Get_C();
    memcpy(iter_key[0], key_1, 16);
    memcpy(iter_key[1], key_2, 16);
    memcpy(iter1, key_1, 16);
    memcpy(iter2, key_2, 16);

    for (int i = 0; i < 4; i++) {
        GOST_Kuz_F(iter1, iter2, iter_C[0 + 8 * i], iter3, iter4);
        GOST_Kuz_F(iter3, iter4, iter_C[1 + 8 * i], iter1, iter2);
        GOST_Kuz_F(iter1, iter2, iter_C[2 + 8 * i], iter3, iter4);
        GOST_Kuz_F(iter3, iter4, iter_C[3 + 8 * i], iter1, iter2);
        GOST_Kuz_F(iter1, iter2, iter_C[4 + 8 * i], iter3, iter4);
        GOST_Kuz_F(iter3, iter4, iter_C[5 + 8 * i], iter1, iter2);
        GOST_Kuz_F(iter1, iter2, iter_C[6 + 8 * i], iter3, iter4);
        GOST_Kuz_F(iter3, iter4, iter_C[7 + 8 * i], iter1, iter2);
        memcpy(iter_key[2 * i + 2], iter1, 16);
        memcpy(iter_key[2 * i + 3], iter2, 16);
    }
}

void GOST_Kuz_Encrypt(const uint8_t* in_blk, uint8_t* out_blk) {
    memcpy(out_blk, in_blk, 16);
    for (int i = 0; i < 9; i++) {
        GOST_Kuz_X(iter_key[i], out_blk, out_blk);
        GOST_Kuz_S(out_blk, out_blk);
        GOST_Kuz_L(out_blk);
    }
    GOST_Kuz_X(out_blk, iter_key[9], out_blk);
}

void GOST_Kuz_Decrypt(const uint8_t* in_blk, uint8_t* out_blk) {
    memcpy(out_blk, in_blk, 16);
    GOST_Kuz_X(out_blk, iter_key[9], out_blk);
    for (int i = 8; i >= 0; i--) {
        GOST_Kuz_reverse_L(out_blk);
        GOST_Kuz_reverse_S(out_blk, out_blk);
        GOST_Kuz_X(iter_key[i], out_blk, out_blk);
    }
}


void process_file(const char* in_path, const char* out_path, int encrypt) {
    FILE* in_file = fopen(in_path, "rb");
    FILE* out_file = fopen(out_path, "wb");
    if (!in_file || !out_file) {
        printf("Error: Cannot open files.\n");
        return;
    }

    uint8_t in_buf[16], out_buf[16];
    size_t bytes_read;

    if (encrypt) {
        while ((bytes_read = fread(in_buf, 1, 16, in_file)) > 0) {
            if (bytes_read < 16) {
                uint8_t pad_val = (uint8_t)(16 - bytes_read);
                for (size_t i = bytes_read; i < 16; i++) in_buf[i] = pad_val;
                GOST_Kuz_Encrypt(in_buf, out_buf);
                fwrite(out_buf, 1, 16, out_file);
            } else {
                GOST_Kuz_Encrypt(in_buf, out_buf);
                fwrite(out_buf, 1, 16, out_file);
                int c = fgetc(in_file);
                if (c == EOF) {
                    memset(in_buf, 16, 16);
                    GOST_Kuz_Encrypt(in_buf, out_buf);
                    fwrite(out_buf, 1, 16, out_file);
                    break;
                } else ungetc(c, in_file);
            }
        }
        fseek(in_file, 0, SEEK_END);
        if (ftell(in_file) == 0) {
            memset(in_buf, 16, 16);
            GOST_Kuz_Encrypt(in_buf, out_buf);
            fwrite(out_buf, 1, 16, out_file);
        }
    } else {
        uint8_t next_buf[16];
        size_t next_read = fread(in_buf, 1, 16, in_file);
        while (next_read == 16) {
            GOST_Kuz_Decrypt(in_buf, out_buf);
            next_read = fread(next_buf, 1, 16, in_file);
            if (next_read == 0) {
                uint8_t pad_val = out_buf[15];
                if (pad_val >= 1 && pad_val <= 16) fwrite(out_buf, 1, 16 - pad_val, out_file);
                else fwrite(out_buf, 1, 16, out_file); 
            } else {
                fwrite(out_buf, 1, 16, out_file);
                memcpy(in_buf, next_buf, 16);
            }
        }
    }
    fclose(in_file);
    fclose(out_file);
    printf("Operation completed successfully.\n");
}


static void shift_left(uint8_t *block) {
    for (int i = 0; i < 15; i++) {
        block[i] = (block[i] << 1) | (block[i+1] >> 7);
    }
    block[15] <<= 1;
}

void process_omac(const char* in_path, const char* out_path, int mac_size) {
    FILE* in_file = fopen(in_path, "rb");
    if (!in_file) {
        printf("Error: Cannot open input file.\n");
        return;
    }

    // 1. Выработка R = e_K(0^n)
    uint8_t R[16] = {0};
    GOST_Kuz_Encrypt(R, R);

    // 2. Выработка K1
    uint8_t K1[16];
    memcpy(K1, R, 16);
    int msb_R = K1[0] & 0x80;
    shift_left(K1);
    if (msb_R) K1[15] ^= 0x87; 

    // 3. Выработка K2
    uint8_t K2[16];
    memcpy(K2, K1, 16);
    int msb_K1 = K2[0] & 0x80;
    shift_left(K2);
    if (msb_K1) K2[15] ^= 0x87;

    uint8_t C[16] = {0}; // C_0 = 0^n
    uint8_t P[16];
    uint8_t next_P[16];
    size_t next_read = fread(next_P, 1, 16, in_file);

    // 4. Обработка пустого файла
    if (next_read == 0) {
        memset(P, 0, 16);
        P[0] = 0x80; // Паддинг по процедуре 3
        GOST_Kuz_X(C, P, C);
        GOST_Kuz_X(C, K2, C); // Неполный блок -> K2
        GOST_Kuz_Encrypt(C, C);
    } else {
        // 5. Обработка файла по блокам
        while (next_read > 0) {
            memcpy(P, next_P, next_read);
            size_t current_read = next_read;
            next_read = fread(next_P, 1, 16, in_file);

            if (next_read == 0) { // Последний блок
                if (current_read == 16) { // Полный блок
                    GOST_Kuz_X(C, P, C);
                    GOST_Kuz_X(C, K1, C); // Полный блок -> K1
                    GOST_Kuz_Encrypt(C, C);
                } else { // Неполный блок
                    P[current_read] = 0x80; // Паддинг 100...0
                    for (size_t i = current_read + 1; i < 16; i++) P[i] = 0x00;
                    GOST_Kuz_X(C, P, C);
                    GOST_Kuz_X(C, K2, C); // Неполный блок -> K2
                    GOST_Kuz_Encrypt(C, C);
                }
            } else { // Промежуточный блок
                GOST_Kuz_X(C, P, C);
                GOST_Kuz_Encrypt(C, C);
            }
        }
    }
    fclose(in_file);

    // Сохранение MAC (усечение до s бит)
    FILE* out_file = fopen(out_path, "wb");
    if (out_file) {
        fwrite(C, 1, mac_size, out_file);
        fclose(out_file);
    }

    printf("MAC (%d bytes) successfully generated: ", mac_size);
    for(int i = 0; i < mac_size; i++) printf("%02X", C[i]);
    printf("\n");
}

int load_key(const char* filepath) {
    FILE* f = fopen(filepath, "rb");
    if (!f) return 0;
    uint8_t buffer[32];
    size_t read_bytes = fread(buffer, 1, 32, f);
    fclose(f);
    if (read_bytes < 32) return 0;
    
    uint8_t key_1[16], key_2[16];
    memcpy(key_1, buffer, 16);
    memcpy(key_2, buffer + 16, 16);
    GOST_Kuz_Expand_Key(key_1, key_2);
    return 1;
}

void benchmark_key_rotation(int rotation_freq) {
    uint8_t key_1[16] = {0};
    uint8_t key_2[16] = {0};
    uint8_t block[16] = {0};
    uint8_t enc_out[16];
    uint8_t dec_out[16];
    
    printf("Starting 10^6 blocks benchmark (Rotate every %d blocks)...\n", rotation_freq);
    clock_t start = clock();
    
    for (long i = 0; i < 1000000; i++) {
        // Смена ключа (имитация нового ключа и полное развертывание)
        if (i % rotation_freq == 0) {
            key_1[0] += 1; 
            GOST_Kuz_Expand_Key(key_1, key_2);
        }
        
        // Шифрование блока
        GOST_Kuz_Encrypt(block, enc_out);
        
        // Расшифрование блока
        GOST_Kuz_Decrypt(enc_out, dec_out);
        
        // Чтобы оптимизатор компилятора (-O3) не вырезал цикл как "бесполезный",
        // мы подаем результат расшифровки на вход следующей итерации
        memcpy(block, dec_out, 16);
    }
    
    clock_t end = clock();
    double time_spent = (double)(end - start) / CLOCKS_PER_SEC;
    printf("Done! Time spent inside C algorithm: %.3f seconds.\n", time_spent);
}


/*int main(int argc, char** argv) {
    // Обработчик бенчмарка (требует ровно 3 аргумента: программа, -b, частота)
    if (argc == 3 && strcmp(argv[1], "-b") == 0) {
        int freq = atoi(argv[2]);
        benchmark_key_rotation(freq);
        return 0;
    }

    // Если аргументов не 5 (и это не бенчмарк выше), выводим полную справку
    if (argc != 5) {
        printf("Usage:\n");
        printf("  %s <-e|-d|-m> <key_file> <input_file> <output_file>\n", argv[0]);
        printf("  %s -b <freq>\n\n", argv[0]);
        printf("Options:\n");
        printf("  -e : Encrypt\n");
        printf("  -d : Decrypt\n");
        printf("  -m : MAC (OMAC/CMAC) calculation\n");
        printf("  -b : Benchmark 10^6 blocks with key rotation (freq)\n");
        return 1;
    }

    if (!load_key(argv[2])) {
        printf("Error: Invalid key file.\n");
        return 1;
    }

    char mode = argv[1][1];
    if (mode == 'e') {
        process_file(argv[3], argv[4], 1);
    } else if (mode == 'd') {
        process_file(argv[3], argv[4], 0);
    } else if (mode == 'm') {
        process_omac(argv[3], argv[4], 8); 
    } else {
        printf("Invalid operation mode.\n");
        return 1;
    }

    return 0;
    
}
    */
void GOST_Kuz_Expand_Key_Single(const uint8_t* key) {
    uint8_t key_1[16], key_2[16];
    memcpy(key_1, key, 16);
    memcpy(key_2, key + 16, 16);
    GOST_Kuz_Expand_Key(key_1, key_2);
}    