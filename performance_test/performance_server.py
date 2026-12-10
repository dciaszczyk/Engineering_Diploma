"""
pip install paho-mqtt aiocoap
"""
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
import paho.mqtt.client as mqtt
import aiocoap
import aiocoap.resource as resource

#KONFIGURACJA
HTTP_PORT = 8080
COAP_PORT = 5683
MQTT_BROKER = "localhost"
MQTT_PORT = 1883
MQTT_TOPIC = "test/echo"

#SERWER HTTP
class EchoHTTPHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        content_length = int(self.headers.get('Content-Length', 0))
        body = self.rfile.read(content_length)

        # Odsyłamy informację o rozmiarze odebranego ciała żądania
        response = f"received {len(body)} bytes".encode()
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.send_header('Content-Length', str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    def log_message(self, format, *args):
        # Wyciszamy standardowe logi HTTP
        pass

def run_http():
    server = HTTPServer(('0.0.0.0', HTTP_PORT), EchoHTTPHandler)
    print(f"HTTP serwer nasłuchuje na porcie {HTTP_PORT}")
    server.serve_forever()

#SERWER CoAP
class EchoCoAPResource(resource.Resource):
    async def render_put(self, request):
        payload = request.payload
        print(f"CoAP odebrano {len(payload)} B")
        # Odsyłamy ten sam payload (echo)
        return aiocoap.Message(code=aiocoap.CHANGED, payload=payload)

async def run_coap():
    root = resource.Site()
    root.add_resource(['echo'], EchoCoAPResource())
    await aiocoap.Context.create_server_context(root, bind=('0.0.0.0', COAP_PORT))
    print(f"CoAP serwer nasłuchuje na porcie {COAP_PORT}")
    await aiocoap.Context.create_server_context  # utrzymuje działanie

#KLIENT MQTT
def on_connect(client, userdata, flags, rc):
    print("MQTT: połączono z brokerem, kod:", rc)
    client.subscribe(MQTT_TOPIC)

def on_message(client, userdata, msg):
    print(f"MQTT odebrano {len(msg.payload)} B na temat {msg.topic}")
    # Odsyłamy echem tę samą wiadomość
    client.publish(msg.topic, msg.payload)

def run_mqtt():
    client = mqtt.Client()
    client.on_connect = on_connect
    client.on_message = on_message
    client.connect(MQTT_BROKER, MQTT_PORT, 60)
    client.loop_forever()

#START
if __name__ == "__main__":
    # HTTP w osobnym wątku
    threading.Thread(target=run_http, daemon=True).start()

    # MQTT w osobnym wątku
    threading.Thread(target=run_mqtt, daemon=True).start()

    # CoAP w głównym wątku (aiocoap wymaga pętli asyncio)
    import asyncio
    try:
        asyncio.run(run_coap())
    except KeyboardInterrupt:
        print("\nZamykanie serwera...")