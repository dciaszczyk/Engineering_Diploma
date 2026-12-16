#!/usr/bin/env python3
"""Serwer echo dla examples/ProtocolBenchmark: TCP, HTTP/1.1, HTTPS (TLS), MQTT 3.1.1 (mini-broker) i CoAP (UDP).

Uruchomienie:  python3 bench_server.py [--host ::] [--cert bench_cert.pem --key bench_key.pem]
Porty: 7001 TCP, 7002 HTTP, 7003 HTTPS, 7004 MQTT, 7005 CoAP (UDP). Nasłuch na [::] (IPv6, zwykle też IPv4).

HTTPS: przy pierwszym uruchomieniu serwer generuje samopodpisany certyfikat ECDSA P-256 (CN=onion-bench) poleceniem
`openssl` i wypisuje go. Wklej go do TLS_CA_PEM w sketchu, jeśli chcesz zmierzyć TLS z weryfikacją certyfikatu.
Protokoły są celowo minimalne (odpowiedzi bez nagłówków Date/Server itd.), żeby porównanie narzutu dotyczyło samego protokołu.
"""
import argparse
import asyncio
import os
import ssl
import subprocess
import sys


# ---- TCP: echo ----

async def tcp_conn(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


# ---- HTTP/1.1 (też po TLS): POST /echo odsyła ciało ----

async def http_conn(reader, writer):
    try:
        while True:
            head = await reader.readuntil(b"\r\n\r\n")
            length = 0
            for line in head.split(b"\r\n"):
                if line.lower().startswith(b"content-length:"):
                    length = int(line.split(b":", 1)[1])
            body = await reader.readexactly(length) if length else b""
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError, ssl.SSLError):
        pass
    finally:
        writer.close()


# ---- MQTT 3.1.1: PUBLISH na "bench/req" wraca jako PUBLISH na "bench/reply" do jego subskrybentów ----

subscribers = {}      # temat -> zbiór writerów


def varint(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        out.append(b | 0x80 if n else b)
        if not n:
            return bytes(out)


async def mqtt_conn(reader, writer):
    try:
        while True:
            first = (await reader.readexactly(1))[0]
            rem, mult = 0, 1
            while True:
                b = (await reader.readexactly(1))[0]
                rem += (b & 127) * mult
                mult *= 128
                if not b & 128:
                    break
            body = await reader.readexactly(rem) if rem else b""
            kind = first >> 4
            if kind == 1:                                   # CONNECT -> CONNACK
                writer.write(b"\x20\x02\x00\x00")
            elif kind == 8:                                 # SUBSCRIBE -> SUBACK (QoS 0)
                tl = int.from_bytes(body[2:4], "big")
                subscribers.setdefault(body[4:4 + tl].decode(), set()).add(writer)
                writer.write(b"\x90\x03" + body[:2] + b"\x00")
            elif kind == 3:                                 # PUBLISH
                tl = int.from_bytes(body[0:2], "big")
                topic = body[2:2 + tl].decode()
                qos = (first >> 1) & 3
                off = 2 + tl + (2 if qos else 0)
                payload = body[off:]
                if qos == 1:
                    writer.write(b"\x40\x02" + body[2 + tl:4 + tl])
                if topic == "bench/req":
                    reply = b"bench/reply"
                    packet = b"\x30" + varint(2 + len(reply) + len(payload)) + len(reply).to_bytes(2, "big") + reply + payload
                    for w in list(subscribers.get("bench/reply", ())):
                        w.write(packet)
            elif kind == 12:                                # PINGREQ -> PINGRESP
                writer.write(b"\xd0\x00")
            elif kind == 14:                                # DISCONNECT
                break
            await writer.drain()
    except (ConnectionError, asyncio.IncompleteReadError):
        pass
    finally:
        for subs in subscribers.values():
            subs.discard(writer)
        writer.close()


# ---- CoAP (UDP): POST /echo -> ACK 2.04 z tym samym ładunkiem ----

class CoapServer(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if len(data) < 4 or data[0] >> 6 != 1:
            return
        msg_type, tkl = (data[0] >> 4) & 3, data[0] & 15
        mid, token = data[2:4], data[4:4 + tkl]
        i = 4 + tkl
        while i < len(data) and data[i] != 0xFF:            # pomiń opcje (zakładamy długości < 13)
            i += 1 + (data[i] & 15)
        payload = data[i + 1:] if i < len(data) and data[i] == 0xFF else b""
        if msg_type == 0:                                   # CON -> ACK z odpowiedzią w jednym datagramie
            resp = bytes([0x60 | tkl, 0x44]) + mid + token + (b"\xff" + payload if payload else b"")
            self.transport.sendto(resp, addr)


# ---- certyfikat dla HTTPS ----

def ensure_cert(cert, key):
    if not (os.path.exists(cert) and os.path.exists(key)):
        subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                        "-keyout", key, "-out", cert, "-days", "30", "-subj", "/CN=onion-bench",
                        "-addext", "subjectAltName=DNS:onion-bench"], check=True, capture_output=True)
    return open(cert).read()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="::")
    ap.add_argument("--cert", default="bench_cert.pem")
    ap.add_argument("--key", default="bench_key.pem")
    args = ap.parse_args()

    pem = ensure_cert(args.cert, args.key)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(args.cert, args.key)

    loop = asyncio.get_running_loop()
    servers = [
        await asyncio.start_server(tcp_conn, args.host, 7001),
        await asyncio.start_server(http_conn, args.host, 7002),
        await asyncio.start_server(http_conn, args.host, 7003, ssl=ctx),
        await asyncio.start_server(mqtt_conn, args.host, 7004),
    ]
    await loop.create_datagram_endpoint(CoapServer, local_addr=(args.host, 7005))
    print("nasłuch: TCP 7001, HTTP 7002, HTTPS 7003, MQTT 7004, CoAP/UDP 7005 na", args.host)
    print("certyfikat HTTPS (do TLS_CA_PEM w sketchu, opcjonalnie):\n" + pem)
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        sys.exit(0)
