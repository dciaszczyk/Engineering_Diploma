#pragma once

#include <Arduino.h>
#include <ArduinoJson.h>
#include "Relay.h"

namespace onion {

// JSON array -> Relay[]; zwraca liczbę poprawnie sparsowanych wpisów
size_t parseRelays(JsonArrayConst arr, Relay* out, size_t maxCount);

// GET /nodes[?kind=relay|service]; kind = nullptr -> wszystkie
size_t fetchNodes(const char* baseUrl, Relay* out, size_t maxCount,
                  const char* kind = nullptr);

// POST /register (upsert). outIp (opcjonalnie) dostaje IP widziane przez serwer
bool registerNode(const char* baseUrl, const char* kind, uint16_t port,
                  const uint8_t pub[32], String* outIp = nullptr);

// POST /heartbeat; false także gdy serwer nie zna węzła (404)
bool heartbeatNode(const char* baseUrl, const uint8_t pub[32]);

}  // namespace onion