#define _CRT_SECURE_NO_WARNINGS
#include "files.h"
#include "auth.h"
#include "kuznyechik.h"
#include "portable.h"

int get_file_content(char* source_name, uint8_t** f_content, uint64_t* f_size);
int make_hash(char* source, uint8_t* hash_filename);
int write_hash(uint8_t* hash_filename, uint8_t* hash);
int check_hash(char* source_name, uint8_t* hash_filename);

extern uint8_t* streebog(uint8_t* message, uint64_t len);

void print_cipher_blck(uint8_t* state, uint64_t size)
{
    unsigned int i;
    for (i = 0; i < size; i++)
        printf("%02x", state[i]);
    printf("\n");
}

int main(int argc, char **argv)
{
    init_L_table();

    FILE* hash_file = fopen(HASH_NAME, "rb");
    if (hash_file == NULL) {
        if (make_hash(argv[0], HASH_NAME)) {
            return 1;
        }
    }
    else {
        fclose(hash_file);
        if (check_hash(argv[0], HASH_NAME)) {
            return 2;
        }
        if (argc == 3 && argv[1][0] == '-' && argv[1][1] == 'b') {
            int freq = atoi(argv[2]); 
            benchmark_key_rotation(freq);
            return 0; 
        }
        if (argc == 5) {
            FILE* in_file = fopen(argv[3], "rb");
            FILE* out_file = fopen(argv[4], "wb");
            
            if (in_file == NULL || out_file == NULL) {
                printf("Benchmark Error: Cannot open files.\n");
                if (in_file) fclose(in_file);
                if (out_file) fclose(out_file);
                return 1;
            }

            uint64_t size = get_file_size(in_file);
            
            // Для тестов используем эталонный ключ
            uint8_t benchmark_key[32] = {
                0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
                0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
                0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
                0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
            };

            // Флаг '-e' означает шифрование
            if (argv[1][1] == 'e') {
                OMAC_Encrypt_File(in_file, out_file, benchmark_key, size, PAD_MODE_1);
            } 
            // Флаг '-d' означает расшифрование
            else if (argv[1][1] == 'd') {
                int mac_result = OMAC_Decrypt_File(in_file, out_file, benchmark_key, size, PAD_MODE_1);
                if (mac_result != 0) {
                    printf("Decryption refused: OMAC mismatch or damaged data.\n");
                    fclose(out_file);
                    out_file = NULL;
                    remove(argv[4]);
                }
            }

            fclose(in_file);
            if (out_file != NULL) fclose(out_file);
            
            // Мгновенно завершаем программу, не доходя до меню авторизации
            return 0;
        }

        //printf("test");
        uint8_t role;
        uint8_t login[MAX_LOGIN_SIZE + 2];
        uint8_t auth_key[AUTH_KEY_SIZE + 1];
        uint8_t auth_result = entry(login, &role, auth_key);
        uint8_t counter = 0;
        if (!auth_result) {
            printf("Choose an option. Use \"help\" to see all available options:\n");
        }
        if (!auth_result) {
            while (!choose_option(login, &role, auth_key)) {
                if (++counter == OPTIONS_BEFORE_CHECK) {
                    check_hash(argv[0], HASH_NAME);
                    counter = 0;
                }
            }
        }
    }
    return 0;
}

int make_hash(char *source, uint8_t *hash_filename) {
    uint8_t* file_content = NULL;
    printf("Making Hash! New admin, start program again.\n");
    uint64_t size;
    if (get_file_content(source, &file_content, &size)) {
        return 1;
    }

    uint8_t* hash = streebog(file_content, size);
    safe_prefree(file_content, size);
    free(file_content);

    if (hash == NULL) {
        printf("BAD_MALLOC\n");
        return 2;
    }

    int result = write_hash(hash_filename, hash);
    free(hash);
    return result;
}

uint64_t get_file_size(FILE* f);
int get_file_content(char *source_name, uint8_t **f_content, uint64_t *f_size) {
    FILE* self = fopen(source_name, "rb");
    uint64_t size = get_file_size(self);

    uint8_t* file_content = (uint8_t*)malloc(size);
    if (file_content == NULL) {
        printf("BAD_MALLOC\n");
        fclose(self);
        return 1;
    }

    size_t res = fread(file_content, 1, size, self);
    if (res != size) {
        printf("BAD_READING\n");
        free(file_content);
        fclose(self);
        return 2;
    }
    fclose(self);
    *f_size = size;
    *f_content = file_content;
    return 0;
}

int write_hash(uint8_t* hash_filename, uint8_t* hash) {
    FILE* hash_file = fopen(hash_filename, "wb");

    if (hash_file == NULL) {
        printf("HASH_FILE_CREATING_ERROR\n");
        return 1;
    }

    fwrite(hash, 1, HASH_SIZE, hash_file);
    fflush(hash_file);
    fclose(hash_file);
    return 0;
}

int check_hash(char* source_name, uint8_t* hash_filename) {
    uint8_t *file_content = NULL;
    uint64_t size;
    if (get_file_content(source_name, &file_content, &size)) {
        return 1;
    }

    uint8_t *hash = streebog(file_content, size);
    safe_prefree(file_content, size);
    free(file_content);
    if (hash == NULL) {
        return 1;
    }

    FILE* hash_file = fopen(hash_filename, "rb");
    if (hash_file == NULL) {
        free(hash);
        add_log("guest", GUEST, INTEGRITY_MISSING_FILE, GET_EVENT(INTEGRITY_MISSING_FILE), hash_filename);
        return 2;
    }

    uint8_t true_hash[HASH_SIZE];
    size_t was_read = fread(true_hash, 1, HASH_SIZE, hash_file);
    fclose(hash_file);

    int same = (was_read == HASH_SIZE) && consttime_equal(hash, true_hash, HASH_SIZE);
    safe_prefree(hash, HASH_SIZE);
    free(hash);

    if (!same) {
        add_log("guest", GUEST, INTEGRITY_START_BAD, GET_EVENT(INTEGRITY_START_BAD), hash_filename);
        printf("Integrity is broken!\n");
        return 3;
    }
    add_log("guest", GUEST, INTEGRITY_START_GOOD, GET_EVENT(INTEGRITY_START_GOOD), hash_filename);
    return 0;
}
