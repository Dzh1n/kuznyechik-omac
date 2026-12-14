#define _CRT_SECURE_NO_WARNINGS
#include "check.h"
#include "files.h"

static const unsigned char OMAC_Key_test[KUZ_KEY_SIZE] = {
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
    0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef
};

int check_OMAC() {
    FILE* in_file = fopen(test_OMAC_generation_file_in, "rb");
    if (in_file == NULL) {
        printf("check_Test_Omac_ERROR\n");
        return 1;
    }
    
    uint64_t size = get_file_size(in_file);
    
    FILE* out_file = fopen(test_OMAC_generation_file_out, "wb");
    if (out_file == NULL) {
        printf("check_Test_Omac_Out_ERROR\n");
        fclose(in_file);
        return 2;
    }
    
    // Запускаем шифрование и вычисление OMAC
    OMAC_Encrypt_File(in_file, out_file, (uint8_t*)OMAC_Key_test, size, PAD_MODE_1);
    fclose(out_file);
    
    // --- ИСПРАВЛЕННЫЙ БЛОК ЧТЕНИЯ И ПРОВЕРКИ MAC ---
    out_file = fopen(test_OMAC_generation_file_out, "rb");
    if (out_file == NULL) {
        fclose(in_file);
        return 3;
    }

    // Прыгаем в самый конец файла и отступаем 4 байта назад
    fseek(out_file, -4, SEEK_END); 
    
    uint8_t mac_buf[4];
    fread(mac_buf, 1, 4, out_file); 
    
    printf("Coding completed! Your MAC is ");
    for (int i = 0; i < 4; i++) {
        printf("%02X", mac_buf[i]); 
    }
    printf("\n");
    
    // Проверяем эталон 336F4D29 из ГОСТа
    if ((mac_buf[0] == 0x33) && (mac_buf[1] == 0x6F) && (mac_buf[2] == 0x4D) && (mac_buf[3] == 0x29)) {
        printf("Mac is true\n");
    } else {
        printf("Mac is FALSE!\n");
    }
    // ------------------------------------------------
    
    fclose(in_file);
    fclose(out_file);

    return 0;
}
