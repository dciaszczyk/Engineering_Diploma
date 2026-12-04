#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>

// Domyślny logger; można go nadpisać własnym makrem przed includem
#ifndef ONION_LOG
#define ONION_LOG(fmt, ...) Serial.printf("[onion] " fmt "\n", ##__VA_ARGS__)
#endif

namespace helpers {

    // HTTP GET; true tylko dla kodu 200 i poprawnego JSON-a
    bool httpGetJson(const char* url, JsonDocument& doc);

    // HTTP POST z JSON-em; true dla kodu 200 (i poprawnego JSON-a w resp, jeśli podano)
    bool httpPostJson(const char* url, const JsonDocument& req, JsonDocument* resp = nullptr);

}