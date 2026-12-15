// Okresowy podgląd pamięci działającego firmware'u bez zmian w jego logice: zadanie tła co kilka sekund wypisuje
// przez Serial stan sterty i minimalną wolną ilość stosu wybranych zadań (loopTask, stos lwIP, zdarzenia WiFi itd.).
//
// Użycie (jedna z dwóch możliwości):
//   1. dopisz na początku sketcha:  #include <OnionMemProbe.h>
//   2. bez edycji sketcha, flagą kompilacji (arduino-cli):
//        arduino-cli compile --fqbn <płytka> --build-property "compiler.cpp.extra_flags=-include <ścieżka>/OnionMemProbe.h" <sketch>
//      (-include wstawia nagłówek do każdego pliku C++; zmienna `inline` poniżej gwarantuje jedną instancję zadania)
//
// Format linii:
//   [mem] sterta: wolne=... min=... blok=... | stos wolny minimum [B]: loopTask=... tiT=... ...
//     wolne = teraz, min = najniższe od startu układu (szczyt zużycia = rozmiar sterty - min), blok = największy ciągły kawałek.
//     Mały "blok" przy dużym "wolne" oznacza fragmentację. Stos: im bliżej 0, tym bliżej przepełnienia.
#pragma once
#include <Arduino.h>
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

#ifndef ONION_MEMPROBE_INTERVAL_MS
#define ONION_MEMPROBE_INTERVAL_MS 5000
#endif

namespace onion_memprobe {

inline void stackOf(const char* name) {
    TaskHandle_t h = xTaskGetHandle(name);
    if (h) Serial.printf(" %s=%u", name, (unsigned)uxTaskGetStackHighWaterMark(h));
}

inline void probeTask(void*) {
    vTaskDelay(pdMS_TO_TICKS(3000));                         // poczekaj na Serial.begin() w sketchu
    for (;;) {
        Serial.printf("[mem] sterta: wolne=%u min=%u blok=%u | stos wolny minimum [B]:",
                      (unsigned)heap_caps_get_free_size(MALLOC_CAP_INTERNAL),
                      (unsigned)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL),
                      (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL));
        stackOf("loopTask"); stackOf("tiT"); stackOf("sys_evt"); stackOf("wifi"); stackOf("Tmr Svc");
        stackOf("esp_timer"); stackOf("ipc0"); stackOf("ipc1");
        Serial.println();
        vTaskDelay(pdMS_TO_TICKS(ONION_MEMPROBE_INTERVAL_MS));
    }
}

struct Starter {
    Starter() { xTaskCreate(probeTask, "memprobe", 3072, nullptr, 1, nullptr); }
};
inline Starter starter;                                      // jedna instancja, nawet gdy nagłówek trafi do wielu plików

}  // namespace onion_memprobe
