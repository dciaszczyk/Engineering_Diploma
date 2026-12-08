#pragma once

#include <Arduino.h>

// Bajty -> tekst hex (małe litery) + '\0'.
// outSize musi być >= len * 2 + 1, inaczej false.
bool convertBytesToHex(const uint8_t* in, size_t len, char* out, size_t outSize);

// Tekst hex (dowolna wielkość liter) -> dokładnie len bajtów.
// false, gdy długość tekstu != len * 2 albo występuje znak nie-hex.
bool convertHexToBytes(const char* hex, uint8_t* out, size_t len);
