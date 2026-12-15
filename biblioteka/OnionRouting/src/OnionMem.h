// Pomiary pamięci w czasie działania (do sketchy pomiarowych; nie jest to część kryptografii).
//
//   heapFree() / heapMinFree() / heapLargest()  stan sterty wewnętrznej
//   HeapPeak                                    szczytowe zużycie sterty w wybranym odcinku czasu
//   runInTask(fn, arg, stackBytes)              uruchamia fn w nowym zadaniu i zwraca szczytowe zużycie JEGO stosu
//
// Jak działa HeapPeak (i czemu poprzednia wersja kłamała):
//   * Próbnik to JEDNO stałe zadanie, tworzone raz i nigdy nie usuwane. Wcześniej każdy pomiar tworzył i kasował
//     własne zadanie próbkujące; FreeRTOS zwalnia stos i TCB skasowanego zadania dopiero w zadaniu idle, więc
//     ~2,5 KB (stos 2048 B + TCB) pojawiało się czasem w wyniku jako "zostaje" (np. 2552 B przy handshake).
//   * Próbnik jest przypięty do rdzenia 0 i czyta stertę co ok. 25 us (a nie co 1 ms), w seriach ~4 ms przedzielonych
//     jednym tickiem snu (żeby idle i WiFi miały czas). Odczyt heap_caps_get_free_size() nie blokuje sterty.
//   * stop() robi jeszcze jedną próbkę z wątku wołającego. Dzięki temu szczyt NIGDY nie jest mniejszy niż to, co
//     operacja zostawiła po sobie (poprzednio wychodziło "szczyt 0 B, zostaje 2552 B").
//   Nadal jest to próbkowanie, nie rejestr każdej alokacji: bardzo krótka alokacja (rzędu kilkudziesięciu mikrosekund),
//   zwolniona zanim próbnik zdąży ją zobaczyć, może umknąć. Dla typowych operacji (mbedTLS, lwIP, new) to rzadkość.
#pragma once
#include <Arduino.h>
#include <esp_heap_caps.h>
#include <esp_rom_sys.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

namespace onion {

    inline size_t heapFree()    { return heap_caps_get_free_size(MALLOC_CAP_INTERNAL); }
    inline size_t heapMinFree() { return heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL); }   // od startu układu
    inline size_t heapLargest() { return heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL); }

    struct HeapPeakState {
        volatile size_t   minFree = (size_t)-1;
        volatile bool     active  = false;
        volatile uint32_t seq     = 0;          // rośnie przy każdym obrocie pętli próbnika (potwierdzenie dla stop())
        TaskHandle_t      task    = nullptr;
    };
    inline HeapPeakState& heapPeakState() { static HeapPeakState s; return s; }

    class HeapPeak {
    public:
        // Zaczyna próbkowanie. Zwraca wolną stertę w chwili startu (to jest punkt odniesienia "przed").
        size_t start() {
            ensureTask();
            HeapPeakState& s = heapPeakState();
            base_ = heapFree();
            s.minFree = base_;
            s.active = true;
            return base_;
        }
        // Kończy próbkowanie. Zwraca największy spadek wolnej sterty względem startu, czyli szczytowe zużycie w tym czasie.
        size_t stop() {
            HeapPeakState& s = heapPeakState();
            size_t now = heapFree();                          // ostatnia próbka z wątku wołającego
            s.active = false;
            uint32_t seq0 = s.seq;
            while ((uint32_t)(s.seq - seq0) < 2) vTaskDelay(1);   // próbnik na pewno skończył odczyt w toku
            size_t m = s.minFree;
            if (now < m) m = now;
            if (m > base_) m = base_;
            return base_ - m;
        }

    private:
        static void ensureTask() {
            HeapPeakState& s = heapPeakState();
            if (s.task) return;
            #if CONFIG_FREERTOS_UNICORE
            xTaskCreate(&HeapPeak::run, "heappeak", 2048, nullptr, 10, &s.task);
            #else
            xTaskCreatePinnedToCore(&HeapPeak::run, "heappeak", 2048, nullptr, 10, &s.task, 0);
            #endif
            vTaskDelay(pdMS_TO_TICKS(20));                    // niech zadanie wystartuje, zanim ktokolwiek zmierzy "przed"
        }
        static void run(void*) {
            HeapPeakState& s = heapPeakState();
            for (;;) {
                if (!s.active) { s.seq = s.seq + 1; vTaskDelay(1); continue; }
                for (int i = 0; i < 128 && s.active; i++) {
                    size_t f = heapFree();
                    if (f < s.minFree) s.minFree = f;
                    esp_rom_delay_us(25);
                }
                s.seq = s.seq + 1;
                vTaskDelay(1);                                // oddaj rdzeń idle / WiFi
            }
        }
        size_t base_ = 0;
    };

    struct TaskJob {
        void (*fn)(void*);
        void*  arg;
        volatile bool done;
        size_t stackFreeMin;
    };

    inline void taskTrampoline(void* p) {
        TaskJob* j = (TaskJob*)p;
        j->fn(j->arg);
        j->stackFreeMin = uxTaskGetStackHighWaterMark(nullptr);   // w ESP-IDF: bajty
        j->done = true;
        vTaskDelete(nullptr);
    }

    // Uruchamia fn(arg) w nowym zadaniu ze stosem `stackBytes` (przypięte do rdzenia aplikacyjnego, gdy jest dwurdzeniowy)
    // i czeka na koniec. Zwraca szczytowe zużycie stosu tego zadania w bajtach (stackBytes - najmniejsza wolna ilość).
    // Jeśli wynik jest bliski stackBytes, zwiększ stos: pomiar jest wtedy zaniżony (stos mógł się przepełnić).
    inline size_t runInTask(void (*fn)(void*), void* arg, uint32_t stackBytes) {
        TaskJob j;
        j.fn = fn; j.arg = arg; j.done = false; j.stackFreeMin = stackBytes;
        #if CONFIG_FREERTOS_UNICORE
        xTaskCreate(taskTrampoline, "job", stackBytes, &j, 5, nullptr);
        #else
        xTaskCreatePinnedToCore(taskTrampoline, "job", stackBytes, &j, 5, nullptr, 1);
        #endif
        while (!j.done) vTaskDelay(pdMS_TO_TICKS(10));
        return stackBytes - j.stackFreeMin;
    }

}  // namespace onion
