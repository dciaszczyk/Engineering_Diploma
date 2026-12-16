// Pomiary pamięci w czasie działania (do sketchy pomiarowych; nie jest to część kryptografii).
//
//   heapFree() / heapMinFree() / heapLargest()  stan sterty wewnętrznej
//   HeapPeak                                    szczytowe zużycie sterty w wybranym odcinku czasu
//   runInTask(fn, arg, stackBytes)              uruchamia fn w nowym zadaniu i zwraca szczytowe zużycie JEGO stosu
//
// Szczyt sterty to próbkowanie co 1 tick FreeRTOS (zwykle 1 ms) z zadania o wysokim priorytecie, więc krótsze niż
// ok. 1 ms skoki mogą umknąć; alokacje mbedTLS / lwIP trwają zwykle dłużej. Wartości są przybliżeniem, nie rejestrem
// każdej alokacji.
#pragma once
#include <Arduino.h>
#include <esp_heap_caps.h>
#include <freertos/FreeRTOS.h>
#include <freertos/task.h>

namespace onion {

inline size_t heapFree()    { return heap_caps_get_free_size(MALLOC_CAP_INTERNAL); }
inline size_t heapMinFree() { return heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL); }   // od startu układu
inline size_t heapLargest() { return heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL); }

class HeapPeak {
public:
    // Zaczyna próbkowanie. Zwraca wolną stertę w chwili startu (po utworzeniu zadania próbkującego).
    size_t start() {
        minFree_ = (size_t)-1;
        stop_ = false;
        done_ = false;
        xTaskCreate(&HeapPeak::run, "heappeak", 2048, this, configMAX_PRIORITIES - 2, nullptr);
        base_ = heapFree();
        return base_;
    }
    // Kończy próbkowanie. Zwraca największy spadek wolnej sterty względem startu, czyli szczytowe zużycie w tym czasie.
    size_t stop() {
        stop_ = true;
        while (!done_) vTaskDelay(1);
        size_t m = minFree_ < base_ ? minFree_ : base_;
        return base_ - m;
    }

private:
    static void run(void* p) {
        HeapPeak* self = (HeapPeak*)p;
        while (!self->stop_) {
            size_t f = heapFree();
            if (f < self->minFree_) self->minFree_ = f;
            vTaskDelay(1);
        }
        self->done_ = true;
        vTaskDelete(nullptr);
    }
    volatile size_t minFree_ = (size_t)-1;
    volatile bool   stop_ = false, done_ = false;
    size_t          base_ = 0;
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
