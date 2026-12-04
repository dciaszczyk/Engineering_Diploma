#include <WiFi.h>

const char* WIFI_SSID     = "iprivate-4";
const char* WIFI_PASSWORD = "Tciaszczyk1980";

const char* DIR_URL = "http://172.16.102.243:8080";

void setup() {
  Serial.begin(115200);
    delay(200);

    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
    while (WiFi.status() != WL_CONNECTED) {
        delay(500);
        Serial.print('.');
    }
    Serial.printf("\Połączono z siecią WiFi, IP=%s\n", WiFi.localIP().toString().c_str());

}

void loop() {
  // put your main code here, to run repeatedly:

}
