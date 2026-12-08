#pragma once

#include <Arduino.h>

// Domyślny logger; można go nadpisać własnym makrem przed includem
#ifndef ONION_LOG
#define ONION_LOG(fmt, ...) Serial.printf("[onion] " fmt "\n", ##__VA_ARGS__)
#endif