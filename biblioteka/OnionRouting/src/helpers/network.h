#pragma once

#include <Arduino.h>
#include <WiFi.h>
#include <IPAddress.h>

// Łączy z WiFi (STA), włącza IPv6 i czeka na globalny (lub ULA) adres IPv6.
// false po przekroczeniu timeoutu.
bool networkConnectWiFiIPv6(const char* ssid, const char* password, uint32_t timeoutMs = 20000);

// true, gdy interfejs STA ma adres IPv6 inny niż link-local
bool networkHasGlobalIPv6();

// Parsuje tekst jako adres IPv6; false dla IPv4 i śmieci
bool networkParseIPv6(const char* text, IPAddress& out);

// 16 bajtów (kolejność sieciowa) -> IPAddress IPv6
bool networkIPv6FromBytes(const uint8_t bytes[16], IPAddress& out);