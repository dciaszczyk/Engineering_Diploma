"""
Katalog relay/serwisów po surowym TCP.

Protokół: jedno zapytanie na połączenie. Klient wysyła zapytanie, serwer odpowiada
i zamyka połączenie (dzięki temu TIME_WAIT zostaje po stronie serwera, a nie ESP32).
Liczby wielobajtowe: big-endian. Pierwszy bajt odpowiedzi to zawsze status.

  Zapytania
    'R' rejestracja  : [op][kind:1][port:2][pub:32]              = 36 B
    'H' heartbeat    : [op][pub:32]                              = 33 B
    'L' lista        : [op][kind:1][max:1]                       =  3 B   (kind 0xFF = wszystkie)

  Odpowiedzi
    R: [status] + (jeśli OK) [ip:16]            ip = adres IPv6 klienta widziany przez serwer
    H: [status]
    L: [status] + (jeśli OK) [count:1] + count * rekord(51 B)
       rekord = [kind:1][port:2][ip:16][pub:32]

  kind:   0 = relay, 1 = service
  status: 0 OK | 1 zle zapytanie | 2 nieznany wezel | 3 adres klienta nie jest routowalnym IPv6 | 4 pelny

Uruchomienie:  python -m app.relay_list      (zmienne: PORT, TTL, CLEANUP_INTERVAL,
                                              REQUEST_TIMEOUT, MAX_NODES)
"""
import asyncio
import ipaddress
import logging
import os
import struct
import time

PORT = int(os.getenv("PORT", "8080"))
TTL = int(os.getenv("TTL", "300"))
CLEANUP_INTERVAL = int(os.getenv("CLEANUP_INTERVAL", "30"))
REQUEST_TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", "5"))   # czas na dostarczenie całego zapytania
MAX_NODES = int(os.getenv("MAX_NODES", "1000"))

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("directory")

OP_REGISTER, OP_HEARTBEAT, OP_LIST = ord("R"), ord("H"), ord("L")
REQUEST_SIZE = {OP_REGISTER: 36, OP_HEARTBEAT: 33, OP_LIST: 3}

ST_OK, ST_BAD_REQUEST, ST_UNKNOWN_NODE, ST_BAD_ADDRESS, ST_FULL = 0, 1, 2, 3, 4

KIND_RELAY, KIND_SERVICE, KIND_ANY = 0, 1, 0xFF
RECORD = struct.Struct(">BH16s32s")          # kind, port, ip, pub  (51 B)

nodes: dict[bytes, dict] = {}                # pub (32 B) -> {ip, port, kind, last_seen}


def client_ip(peer: str) -> bytes | None:
    """Adres klienta jako 16 bajtów; None, gdy to nie jest routowalny IPv6
    (IPv4, ::ffff:a.b.c.d, link-local, loopback, multicast, ::)."""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return None
    if addr.version != 6 or addr.ipv4_mapped is not None:
        return None
    if addr.is_link_local or addr.is_loopback or addr.is_unspecified or addr.is_multicast:
        return None
    return addr.packed


def _bad() -> bytes:
    return bytes([ST_BAD_REQUEST])


def _register(req: bytes, ip: bytes, now: float) -> bytes:
    kind = req[1]
    port = int.from_bytes(req[2:4], "big")
    pub = bytes(req[4:36])
    if kind not in (KIND_RELAY, KIND_SERVICE) or port == 0:
        return _bad()
    if pub not in nodes and len(nodes) >= MAX_NODES:
        return bytes([ST_FULL])
    nodes[pub] = {"ip": ip, "port": port, "kind": kind, "last_seen": now}
    logger.info("Zarejestrowano [%s]:%d (%s)", ipaddress.IPv6Address(ip), port, pub[:6].hex())
    return bytes([ST_OK]) + ip


def _heartbeat(req: bytes, ip: bytes, now: float) -> bytes:
    node = nodes.get(bytes(req[1:33]))
    if node is None:
        return bytes([ST_UNKNOWN_NODE])
    node["last_seen"] = now
    node["ip"] = ip
    return bytes([ST_OK])


def _list(kind: int, limit: int, now: float) -> bytes:
    if kind not in (KIND_RELAY, KIND_SERVICE, KIND_ANY):
        return _bad()
    live = [
        (pub, n) for pub, n in nodes.items()
        if now - n["last_seen"] <= TTL and (kind == KIND_ANY or n["kind"] == kind)
    ][:limit]
    body = b"".join(RECORD.pack(n["kind"], n["port"], n["ip"], pub) for pub, n in live)
    return bytes([ST_OK, len(live)]) + body


def handle_request(req: bytes, peer: str, now: float | None = None) -> bytes:
    """Czysta funkcja: zapytanie (bajty) + adres klienta -> odpowiedź (bajty)."""
    now = time.monotonic() if now is None else now
    if not req or REQUEST_SIZE.get(req[0]) != len(req):
        return _bad()

    op = req[0]
    if op == OP_LIST:
        return _list(req[1], req[2], now)

    ip = client_ip(peer)
    if ip is None:
        return bytes([ST_BAD_ADDRESS])
    return _register(req, ip, now) if op == OP_REGISTER else _heartbeat(req, ip, now)


async def _read_and_handle(reader: asyncio.StreamReader, peer: str) -> bytes:
    op = await reader.readexactly(1)
    size = REQUEST_SIZE.get(op[0])
    if size is None:
        return _bad()
    rest = await reader.readexactly(size - 1)
    return handle_request(op + rest, peer)


async def handle_connection(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    peername = writer.get_extra_info("peername")
    peer = peername[0] if peername else ""
    try:
        response = await asyncio.wait_for(_read_and_handle(reader, peer), REQUEST_TIMEOUT)
        writer.write(response)
        await writer.drain()
    except (asyncio.TimeoutError, asyncio.IncompleteReadError, ConnectionError):
        pass                                    # niekompletne zapytanie / klient zniknął
    finally:
        writer.close()                          # serwer zamyka pierwszy (TIME_WAIT po jego stronie)
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def cleanup_task():
    while True:
        await asyncio.sleep(CLEANUP_INTERVAL)
        now = time.monotonic()
        expired = [p for p, n in nodes.items() if now - n["last_seen"] > TTL]
        for p in expired:
            del nodes[p]
        if expired:
            logger.info("Usunieto %d martwych wezlow", len(expired))


async def main():
    server = await asyncio.start_server(handle_connection, host="::", port=PORT, reuse_address=True)
    cleanup = asyncio.create_task(cleanup_task())
    logger.info("Directory na [::]:%d, TTL=%ds", PORT, TTL)
    try:
        async with server:
            await server.serve_forever()
    finally:
        cleanup.cancel()


if __name__ == "__main__":
    asyncio.run(main())