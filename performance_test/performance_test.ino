//pomiary RTT dla poszczególnych protokołów

#include <WiFi.h>
#include <esp-mqtt-arduino.h>
#include <HTTPClient.h>
#include <coap-simple.h>

//KONFIGURACJA
const char* ssid = "iprivate-4";
const char* password = "Tciaszczyk1980";

const char* HTTP_HOST = "172.16.102.243";   
const int   HTTP_PORT = 8080;
const char* COAP_HOST = "172.16.102.243";   
const int   COAP_PORT = 5683;
const char* MQTT_BROKER = "mqtt://172.16.102.243:1883"; 

//OBIEKTY
WiFiUDP udp;
Coap coap(udp);
Mqtt5ClientESP32 mqtt;

//Callbacki MQTT
volatile bool mqttConnected = false;
volatile bool mqttMessageReceived = false;
unsigned long mqttStartUs = 0;
unsigned long mqttLatencyUs = 0;

//Callbacki CoAP
volatile bool coapResponseReceived = false;
unsigned long coapStartUs = 0;
unsigned long coapLatencyUs = 0;
int coapReceivedBytes = 0;

void onMqttConnected() {
  mqttConnected = true;
  Serial.println("MQTT: połączono");
}

void onMqttMessage(const char* topic, size_t topic_len,
                   const uint8_t* data, size_t len) {
  // Odbieramy odpowiedź z serwera (echo)
  mqttLatencyUs = micros() - mqttStartUs;
  mqttMessageReceived = true;
  Serial.printf("MQTT: odpowiedź, %u bajtów\n", len);
}

void onCoapResponse(CoapPacket &packet, IPAddress ip, int port) {
  coapLatencyUs = micros() - coapStartUs;
  coapResponseReceived = true;
  coapReceivedBytes = packet.payloadlen;
  Serial.printf("CoAP: odpowiedź, %d bajtów\n", coapReceivedBytes);
}

void setup() {
  Serial.begin(115200);
  delay(1000);

  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println("\nWiFi połączone. IP: " + WiFi.localIP().toString());

  //MQTT
  mqtt.onConnected(onMqttConnected);
  mqtt.onMessage(onMqttMessage);
  mqtt.begin(MQTT_BROKER, "esp32-test");
  mqtt.connect();

  //CoAP 
  coap.response(onCoapResponse);
  coap.start();

  delay(1000);
}

void loop() {
  const int dlugosci[] = {1, 10, 100, 490 ,1000};
  const int liczbaProb = sizeof(dlugosci) / sizeof(dlugosci[0]);

  for (int i = 0; i < liczbaProb; i++) {
    int dlugosc = dlugosci[i];

    String payload = "";
    for (int j = 0; j < dlugosc; j++) payload += 'A';

    Serial.printf("\n--- Test dla payloadu %d B ---\n", dlugosc);

    //MQTT
    if (mqttConnected) {
      mqttStartUs = micros();
      mqttMessageReceived = false;
      // Publikujemy na temat, na który serwer Python odpowiada echem
      mqtt.publish("test/echo", payload.c_str(), 1); // QoS 1
      unsigned long startWait = millis();
      while (!mqttMessageReceived && millis() - startWait < 2000) delay(10);
      if (mqttMessageReceived) {
        Serial.printf("MQTT: czas=%.2f ms\n", mqttLatencyUs / 1000.0);
      } else {
        Serial.println("MQTT: brak odpowiedzi (timeout)");
      }
    } else {
      Serial.println("MQTT: brak połączenia – pomijam");
    }

    //HTTP
    {
      HTTPClient http;
      String url = String("http://") + HTTP_HOST + ":" + HTTP_PORT + "/echo";
      http.begin(url);
      http.addHeader("Content-Type", "text/plain");

      unsigned long t0 = micros();
      int httpCode = http.POST(payload);
      unsigned long t1 = micros();

      if (httpCode > 0) {
        String response = http.getString();
        Serial.printf("HTTP: kod=%d, czas=%.2f ms, odpowiedź=%s\n",
                      httpCode, (t1 - t0) / 1000.0, response.c_str());
      } else {
        Serial.printf("HTTP: błąd %d\n", httpCode);
      }
      http.end();
    }

    //CoAP 
    {
      coapStartUs = micros();
      coapResponseReceived = false;

      // Wysyłamy PUT z payloadem na ścieżkę /echo
      coap.put(IPAddress(192,168,1,100), COAP_PORT, "echo",
               payload.c_str(), payload.length());

      unsigned long startWait = millis();
      while (!coapResponseReceived && millis() - startWait < 2000) {
        coap.loop();
        delay(5);
      }

      if (coapResponseReceived) {
        Serial.printf("CoAP: czas=%.2f ms, odebrano %d B\n",
                      coapLatencyUs / 1000.0, coapReceivedBytes);
      } else {
        Serial.println("CoAP: brak odpowiedzi (timeout)");
      }
    }

    delay(1000); 
  }

  delay(10000);
}