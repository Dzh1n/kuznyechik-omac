#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "kuznyechik.h"
#include "modes.h"
#include "omac.h"
#include "stribog.h"
#include "files.h"

static int pass = 0, fail = 0;

static void check(const char* name, int ok, const char* detail) {
    if (ok) {
        printf("PASS  %s\n", name);
        pass++;
    }
    else {
        printf("FAIL  %s  [%s]\n", name, detail);
        fail++;
    }
}

static void unhex(const char* s, uint8_t* out) {
    for (size_t i = 0; s[2 * i]; i++) {
        sscanf(s + 2 * i, "%2hhx", &out[i]);
    }
}

static void unhex_reversed(const char* s, uint8_t* out) {
    size_t len = strlen(s) / 2;
    unhex(s, out);
    for (size_t i = 0; i < len / 2; i++) {
        uint8_t tmp = out[i];
        out[i] = out[len - 1 - i];
        out[len - 1 - i] = tmp;
    }
}

static uint64_t seed_state = 0x243F6A8885A308D3ULL;

static void fill(uint8_t* buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        seed_state ^= seed_state << 13;
        seed_state ^= seed_state >> 7;
        seed_state ^= seed_state << 17;
        buf[i] = (uint8_t)seed_state;
    }
}

static int same(const uint8_t* a, const uint8_t* b, size_t len) {
    return memcmp(a, b, len) == 0;
}

static void test_kuznyechik(void) {
    // Контрольный пример ГОСТ 34.12-2018
    uint8_t key[32], a[16], expected[16], c[16], d[16];
    unhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef", key);
    unhex("1122334455667700ffeeddccbbaa9988", a);
    unhex("7f679d90bebc24305a468d42b9d4edcd", expected);

    init_L_table();
    GOST_Kuz_Expand_Key(key, key + 16);
    GOST_Kuz_Encrypt(a, c);
    GOST_Kuz_Decrypt(c, d);
    check("Кузнечик: E(K, a) из контрольного примера ГОСТ 34.12-2018", same(c, expected, 16), "");
    check("Кузнечик: D(K, E(a)) = a", same(d, a, 16), "");
}

static void test_omac_example(void) {
    // Контрольный пример имитовставки ГОСТ 34.13-2018
    uint8_t key[32], tag[4], expected[4];
    unhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef", key);
    unhex("336f4d29", expected);

    FILE* in = fopen("tests/data/Test_Omac.txt", "rb");
    if (in == NULL) {
        check("OMAC: открыт файл tests/data/Test_Omac.txt", 0, "файл не найден, запускайте из корня репозитория");
        return;
    }
    FILE* out = fopen("test_omac.bin", "wb");
    OMAC_Encrypt_File(in, out, key, get_file_size(in), PAD_MODE_1);
    fclose(in);
    fclose(out);

    out = fopen("test_omac.bin", "rb");
    fseek(out, -4, SEEK_END);
    fread(tag, 1, 4, out);
    fclose(out);
    remove("test_omac.bin");

    check("OMAC: имитовставка из контрольного примера ГОСТ 34.13-2018", same(tag, expected, 4), "");
}

static void test_streebog_vector(const char* name, const char* message_hex,
                                 const char* h256_hex, const char* h512_hex) {
    // Контрольные примеры ГОСТ 34.11-2018
    uint8_t message[256], h256[32], h512[64], expected256[32], expected512[64];
    unhex_reversed(message_hex, message);
    unhex_reversed(h256_hex, expected256);
    unhex_reversed(h512_hex, expected512);
    size_t len = strlen(message_hex) / 2;

    stribog_ctx_t ctx;
    streebog_init(&ctx, HASH256);
    streebog_update(&ctx, message, len);
    streebog_final(&ctx, h256);
    check(name, same(h256, expected256, 32), "Стрибог-256");

    streebog_init(&ctx, HASH512);
    streebog_update(&ctx, message, len / 3);
    streebog_update(&ctx, message + len / 3, len - len / 3);
    streebog_final(&ctx, h512);
    check(name, same(h512, expected512, 64), "Стрибог-512");
}

static void write_file(const char* name, const uint8_t* data, size_t len) {
    FILE* f = fopen(name, "wb");
    fwrite(data, 1, len, f);
    fclose(f);
}

static void encrypt_file(const char* in_name, const char* out_name, const uint8_t* key, uint64_t size) {
    FILE* in = fopen(in_name, "rb");
    FILE* out = fopen(out_name, "wb");
    OMAC_Encrypt_File(in, out, (uint8_t*)key, size, PAD_MODE_1);
    fclose(in);
    fclose(out);
}

static int decrypt_file(const char* in_name, const char* out_name, const uint8_t* key, int* was_written) {
    FILE* in = fopen(in_name, "rb");
    FILE* out = fopen(out_name, "wb");
    int rc = OMAC_Decrypt_File(in, out, (uint8_t*)key, get_file_size(in), PAD_MODE_1);
    fclose(in);
    fclose(out);
    in = fopen(out_name, "rb");
    *was_written = get_file_size(in) != 0;
    fclose(in);
    return rc;
}

static void flip_byte(const char* name, long offset_from_end) {
    FILE* f = fopen(name, "r+b");
    fseek(f, offset_from_end, SEEK_END);
    int value = fgetc(f);
    fseek(f, offset_from_end, SEEK_END);
    fputc(value ^ 0xFF, f);
    fclose(f);
}

static void test_key_info_file(void) {
    uint8_t kek[32], other[32], data[58], back[58];
    unhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef", kek);
    unhex("fedcba98765432100123456789abcdef8899aabbccddeeff0011223344556677", other);
    fill(data, 58);

    write_file("test_src.bin", data, 58);
    FILE* in = fopen("test_src.bin", "rb");
    FILE* out = fopen("test_tmp.bin", "wb");
    ECB_Encrypt_File(in, out, other, 58, PAD_MODE_2);
    fclose(in);
    fclose(out);
    in = fopen("test_src.bin", "rb");
    out = fopen("test_tmp.bin", "wb");
    ECB_Encrypt_File(in, out, kek, 58, PAD_MODE_2);
    fclose(in);
    fclose(out);
    in = fopen("test_tmp.bin", "rb");
    uint64_t enc_size = get_file_size(in);
    fclose(in);

    in = fopen("test_src.bin", "rb");
    out = fopen("test_tmp2.bin", "wb");
    ECB_Encrypt_File(in, out, other, 58, PAD_MODE_2);
    fclose(in);
    fclose(out);
    in = fopen("test_tmp.bin", "rb");
    out = fopen("test_tmp2.bin", "wb");
    ECB_Decrypt_File(in, out, kek, enc_size, PAD_MODE_2);
    fclose(in);
    fclose(out);
    in = fopen("test_tmp2.bin", "rb");
    size_t got = fread(back, 1, 58, in);
    fclose(in);

    check("Файл ключевой информации шифруется и расшифровывается переданным ключом",
        got == 58 && same(data, back, 58), "");
    remove("test_src.bin");
    remove("test_tmp.bin");
    remove("test_tmp2.bin");
}

static void test_files(void) {
    const char* in_name = "test_in.bin";
    const char* enc_name = "test_enc.bin";
    const char* dec_name = "test_dec.bin";

    uint8_t key[32], wrong_key[32];
    unhex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef", key);
    memcpy(wrong_key, key, 32);
    wrong_key[0] ^= 1;

    const uint64_t sizes[] = {0, 1, 15, 16, 17, 31, 32, 33, 1000, 65536, 65552, 1048576, 1048592, 2097189};
    const int count = (int)(sizeof(sizes) / sizeof(sizes[0]));
    int roundtrip_ok = 0, tamper_detected = 0, tamper_cases = 0;

    uint8_t* data = malloc((size_t)2097189);
    uint8_t* back = malloc((size_t)2097189);
    int written = 0;
    int rc = 0;

    for (int i = 0; i < count; i++) {
        uint64_t size = sizes[i];
        fill(data, (size_t)size);

        write_file(in_name, data, (size_t)size);
        encrypt_file(in_name, enc_name, key, size);

        rc = decrypt_file(enc_name, dec_name, key, &written);
        FILE* f = fopen(dec_name, "rb");
        fread(back, 1, (size_t)size, f);
        fclose(f);
        if (rc == 0 && (written || size == 0) && same(data, back, (size_t)size)) roundtrip_ok++;

        // Неверный ключ
        rc = decrypt_file(enc_name, dec_name, wrong_key, &written);
        if (rc != 0 && !written) tamper_detected++;

        // Подмена имитовставки
        flip_byte(enc_name, -1);
        rc = decrypt_file(enc_name, dec_name, key, &written);
        if (rc != 0 && !written) tamper_detected++;

        // Подмена шифртекста при верной имитовставке
        encrypt_file(in_name, enc_name, key, size);
        flip_byte(enc_name, 0);
        rc = decrypt_file(enc_name, dec_name, key, &written);
        if (rc != 0 && !written) tamper_detected++;

        tamper_cases += 3;
    }
    free(data);
    free(back);

    char detail[64];
    snprintf(detail, sizeof(detail), "прошло %d из %d", roundtrip_ok, count);
    check("Файлы: round-trip шифрование и расшифрование с проверкой имитовставки", roundtrip_ok == count, detail);
    snprintf(detail, sizeof(detail), "обнаружено %d из %d", tamper_detected, tamper_cases);
    check("Файлы: неверный ключ, подмена имитовставки и шифртекста обнаруживаются", tamper_detected == tamper_cases, detail);

    const uint8_t junk[25] = {0};
    write_file(enc_name, junk, 5);
    int bad_short = decrypt_file(enc_name, dec_name, key, &written) == 2 && !written;
    write_file(enc_name, junk, 25);
    int bad_size = decrypt_file(enc_name, dec_name, key, &written) == 2 && !written;
    check("Файлы: усечённый файл и файл не кратной блоку длины отклоняются", bad_short && bad_size, "");

    remove(in_name);
    remove(enc_name);
    remove(dec_name);
}

int main(void) {
    init_L_table();

    test_kuznyechik();
    test_omac_example();
    test_streebog_vector("Стрибог: контрольный пример 1 ГОСТ 34.11-2018",
        "323130393837363534333231303938373635343332313039383736353433323130393837363534333231303938373635343332313039383736353433323130",
        "00557be5e584fd52a449b16b0251d05d27f94ab76cbaa6da890b59d8ef1e159d",
        "486f64c1917879417fef082b3381a4e211c324f074654c38823a7b76f830ad00fa1fbae42b1285c0352f227524bc9ab16254288dd6863dccd5b9f54a1ad0541b");
    test_streebog_vector("Стрибог: контрольный пример 2 ГОСТ 34.11-2018",
        "fbe2e5f0eee3c820fbeafaebef20fffbf0e1e0f0f520e0ed20e8ece0ebe5f0f2f120fff0eeec20f120faf2fee5e2202ce8f6f3ede220e8e6eee1e8f0f2d1202ce8f0f2e5e220e5d1",
        "508f7e553c06501d749a66fc28c6cac0b005746d97537fa85d9e40904efed29d",
        "28fbc9bada033b1460642bdcddb90c3fb3e56c497ccd0f62b8a2ad4935e85f037613966de4ee00531ae60f3b5a47f8dae06915d5f2f194996fcabf2622e6881e");
    test_key_info_file();
    test_files();

    printf("RESULT pass=%d fail=%d\n", pass, fail);
    return fail == 0 ? 0 : 1;
}
