#include "conversion.h"
#include <HEXBuilder.h>   // wbudowane w rdzeń ESP32

bool convertBytesToHex(const uint8_t* in, size_t len, char* out, size_t outSize) {
    if (!in || !out || outSize < len * 2 + 1) return false;

    HEXBuilder::bytes2hex(out, len * 2 + 1, in, len);
    out[len * 2] = '\0';
    return true;
}

bool convertHexToBytes(const char* hex, uint8_t* out, size_t len) {
    if (!hex || !out || strlen(hex) != len * 2) return false;

    // Walidacja znaków sami, żeby nie zależeć od zachowania parsera przy złych danych
    for (size_t i = 0; i < len * 2; i++) {
        if (!isxdigit(static_cast<unsigned char>(hex[i]))) return false;
    }

    HEXBuilder::hex2bytes(out, len, hex);
    return true;
}
