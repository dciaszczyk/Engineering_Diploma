#include <WiFi.h>
#include <RelayDirectory.h>

#define NODE_PORT             8080
#define NODE_KIND             "relay"
#define HEARTBEAT_INTERVAL_MS 60000UL   

const char* WIFI_SSID     = "iprivate-4";
const char* WIFI_PASSWORD = "Tciaszczyk1980";
const char* DIR_URL       = "http://172.16.102.243:8080";

static const uint8_t TEST_KEY[32] = {
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10,
    0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18,
    0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F, 0x20
};

static bool registered = false;
static unsigned long lastBeat = 0;

// Rejestracja; zapisuje wynik w `registered`
static void doRegister() {
    String ip;
    registered = onion::registerNode(DIR_URL, NODE_KIND, NODE_PORT, TEST_KEY, &ip);
    if (registered) Serial.printf("Zarejestrowano, IP widziane przez serwer: %s\n", ip.c_str());
    else            Serial.println("BLAD: rejestracja nieudana");
}

// Heartbeat; jeśli serwer nas nie zna (np. restart serwera) -> rejestruj ponownie
static void doHeartbeat() {
    if (registered && onion::heartbeatNode(DIR_URL, TEST_KEY)) {
        Serial.println("[HEARTBEAT] OK");
        return;
    }
    Serial.println("[HEARTBEAT] brak/blad -> ponowna rejestracja");
    doRegister();
}

void setup() {
    Serial.begin(115200);
    delay(200);

    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);

    Serial.printf("Lacze z %s", WIFI_SSID);
    unsigned long t0 = millis();
    while (WiFi.status() != WL_CONNECTED) {
        if (millis() - t0 > 20000) {
            Serial.println("\nBrak WiFi, restart");
            ESP.restart();
        }
        delay(500);
        Serial.print('.');
    }
    Serial.printf("\nPolaczono, IP=%s\n", WiFi.localIP().toString().c_str());

    doRegister();

    onion::Relay relays[20];
    size_t count = onion::fetchNodes(DIR_URL, relays, 20);
    Serial.printf("Pobrano wpisow: %u\n", (unsigned)count);
    for (size_t i = 0; i < count; i++) {
        Serial.printf("\nNODE %u\n", (unsigned)(i + 1));
        relays[i].print();
    }

    lastBeat = millis();
}

void loop() {
    if (millis() - lastBeat >= HEARTBEAT_INTERVAL_MS) {
        lastBeat = millis();
        if (WiFi.status() == WL_CONNECTED) doHeartbeat();
        else Serial.println("[HEARTBEAT] brak WiFi");
    }
    delay(100);
}