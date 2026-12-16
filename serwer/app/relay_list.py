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

Podgląd (HTTP, tylko odczyt, niezależny od protokołu powyżej):
    GET /            strona z żywymi i martwymi węzłami (odświeża się sama)
    GET /api/nodes   to samo w JSON

Uruchomienie:  python -m app.relay_list      (zmienne: PORT, TTL, CLEANUP_INTERVAL,
                                              REQUEST_TIMEOUT, MAX_NODES,
                                              STATUS_HOST, STATUS_PORT, DEAD_RETENTION)
"""
import asyncio
import ipaddress
import json
import logging
import os
import struct
import time
from datetime import datetime, timezone

PORT = int(os.getenv("PORT", "8080"))
TTL = int(os.getenv("TTL", "120"))
CLEANUP_INTERVAL = int(os.getenv("CLEANUP_INTERVAL", "60"))
REQUEST_TIMEOUT = float(os.getenv("REQUEST_TIMEOUT", "5"))   # czas na dostarczenie całego zapytania
MAX_NODES = int(os.getenv("MAX_NODES", "1000"))

# Podgląd. Domyślnie tylko localhost; STATUS_HOST="::" wystawia go na świat (bez uwierzytelniania!).
STATUS_HOST = os.getenv("STATUS_HOST", "127.0.0.1")
STATUS_PORT = int(os.getenv("STATUS_PORT", "8081"))          # 0 = podgląd wyłączony
DEAD_RETENTION = int(os.getenv("DEAD_RETENTION", "600"))     # jak długo (s) pamiętać martwe węzły

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("directory")

OP_REGISTER, OP_HEARTBEAT, OP_LIST = ord("R"), ord("H"), ord("L")
REQUEST_SIZE = {OP_REGISTER: 36, OP_HEARTBEAT: 33, OP_LIST: 3}

ST_OK, ST_BAD_REQUEST, ST_UNKNOWN_NODE, ST_BAD_ADDRESS, ST_FULL = 0, 1, 2, 3, 4

KIND_RELAY, KIND_SERVICE, KIND_ANY = 0, 1, 0xFF
KIND_NAMES = {KIND_RELAY: "relay", KIND_SERVICE: "service"}
RECORD = struct.Struct(">BH16s32s")          # kind, port, ip, pub  (51 B)

nodes: dict[bytes, dict] = {}                # pub (32 B) -> {ip, port, kind, last_seen}
dead: dict[bytes, dict] = {}                 # węzły usunięte przez cleanup (tylko do podglądu)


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
    dead.pop(pub, None)                      # wrócił do żywych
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
            dead[p] = nodes.pop(p)              # zapamiętaj do podglądu
        # zapomnij te, które umarły dawniej niż DEAD_RETENTION temu
        stale = [p for p, n in dead.items() if now - n["last_seen"] - TTL > DEAD_RETENTION]
        for p in stale:
            del dead[p]
        if expired:
            logger.info("Usunieto %d martwych wezlow", len(expired))


# ---------------------------------------------------------------- podgląd (HTTP)

def snapshot(now: float | None = None, wall: float | None = None) -> dict:
    """Stan katalogu: żywe węzły oraz martwe z ostatnich DEAD_RETENTION sekund."""
    now = time.monotonic() if now is None else now
    wall = time.time() if wall is None else wall

    def row(pub: bytes, n: dict) -> dict:
        ip = str(ipaddress.IPv6Address(n["ip"]))
        age = now - n["last_seen"]
        return {
            "role": KIND_NAMES.get(n["kind"], str(n["kind"])),
            "pub": pub.hex(),
            "ip": ip,
            "port": n["port"],
            "addr": f"[{ip}]:{n['port']}",
            "last_seen_ago": int(age),
            "last_seen": datetime.fromtimestamp(wall - age, timezone.utc).isoformat(timespec="seconds"),
            "dead_for": max(0, int(age - TTL)),
        }

    alive, gone = [], []
    # nodes może jeszcze trzymać węzły po TTL (przed cleanup) - traktujemy je jak martwe
    for pub, n in list(nodes.items()) + list(dead.items()):
        age = now - n["last_seen"]
        if age <= TTL:
            alive.append((age, row(pub, n)))
        elif age - TTL <= DEAD_RETENTION:
            gone.append((age, row(pub, n)))
    alive.sort(key=lambda t: t[0])
    gone.sort(key=lambda t: t[0])
    return {
        "ttl": TTL,
        "dead_retention": DEAD_RETENTION,
        "generated": datetime.fromtimestamp(wall, timezone.utc).isoformat(timespec="seconds"),
        "alive": [r for _, r in alive],
        "dead": [r for _, r in gone],
    }


STATUS_PAGE = """<!doctype html>
<html lang="pl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Directory - podgląd</title>
<style>
  :root { color-scheme: light dark; --bd: #8884; --mute: #888; }
  body { font: 14px/1.4 system-ui, sans-serif; margin: 1.5rem; }
  h1 { font-size: 1.2rem; margin: 0 0 .25rem; }
  h2 { font-size: 1rem; margin: 1.5rem 0 .5rem; }
  .mute { color: var(--mute); }
  .scroll { overflow-x: auto; }
  table { border-collapse: collapse; width: 100%; }
  th, td { text-align: left; padding: .35rem .6rem; border-bottom: 1px solid var(--bd); white-space: nowrap; }
  td.key, td.addr { font-family: ui-monospace, monospace; font-size: 12px; }
  .tag { padding: 1px 8px; border-radius: 9px; font-size: 12px; border: 1px solid var(--bd); }
  .relay { background: #1d9e7522; } .service { background: #7f77dd22; }
</style></head><body>
<h1>Directory</h1>
<div class="mute" id="meta">ładowanie…</div>
<h2>Żywe (<span id="na">0</span>)</h2>
<div class="scroll"><table id="alive"></table></div>
<h2>Martwe z ostatnich <span id="win"></span> (<span id="nd">0</span>)</h2>
<div class="scroll"><table id="dead"></table></div>
<script>
function fmt(s) {
  if (s < 60) return s + " s";
  if (s < 3600) return Math.floor(s / 60) + " min " + (s % 60) + " s";
  return Math.floor(s / 3600) + " h " + Math.floor((s % 3600) / 60) + " min";
}
function cell(tr, text, cls) {
  const td = document.createElement("td");
  if (cls) td.className = cls;
  td.textContent = text;
  tr.appendChild(td);
  return td;
}
function render(id, rows, cols, empty) {
  const t = document.getElementById(id);
  t.replaceChildren();
  const head = t.insertRow();
  for (const c of cols) { const th = document.createElement("th"); th.textContent = c[0]; head.appendChild(th); }
  if (!rows.length) {
    const td = t.insertRow().insertCell(); td.colSpan = cols.length; td.className = "mute"; td.textContent = empty;
    return;
  }
  for (const r of rows) {
    const tr = t.insertRow();
    for (const c of cols) {
      const td = cell(tr, c[1](r), c[2]);
      if (c[2] === "role") { td.className = ""; td.textContent = ""; const s = document.createElement("span"); s.className = "tag " + r.role; s.textContent = r.role; td.appendChild(s); }
    }
  }
}
const base = [["Rola", r => r.role, "role"], ["Adres", r => r.addr, "addr"], ["Klucz", r => r.pub, "key"]];
async function tick() {
  try {
    const d = await (await fetch("/api/nodes", { cache: "no-store" })).json();
    document.getElementById("meta").textContent = "TTL " + d.ttl + " s · odświeżono " + d.generated;
    document.getElementById("win").textContent = fmt(d.dead_retention);
    document.getElementById("na").textContent = d.alive.length;
    document.getElementById("nd").textContent = d.dead.length;
    render("alive", d.alive, base.concat([["Ostatni sygnał", r => fmt(r.last_seen_ago) + " temu"]]), "brak żywych węzłów");
    render("dead", d.dead, base.concat([["Ostatni sygnał", r => r.last_seen], ["Martwy od", r => fmt(r.dead_for)]]), "brak martwych węzłów");
  } catch (e) {
    document.getElementById("meta").textContent = "błąd pobierania: " + e;
  }
}
tick(); setInterval(tick, 2000);
</script></body></html>
"""


async def _read_http_head(reader: asyncio.StreamReader) -> str:
    request_line = (await reader.readline()).decode("latin-1")
    while True:                                  # nagłówki ignorujemy
        line = await reader.readline()
        if line in (b"\r\n", b"\n", b""):
            return request_line


def _http_response(status: str, ctype: str, body: bytes) -> bytes:
    head = (f"HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\n"
            "Cache-Control: no-store\r\nConnection: close\r\n\r\n")
    return head.encode("latin-1") + body


async def handle_status(reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
    try:
        parts = (await asyncio.wait_for(_read_http_head(reader), REQUEST_TIMEOUT)).split()
        method, path = (parts[0], parts[1].split("?")[0]) if len(parts) >= 2 else ("", "")
        if method != "GET":
            resp = _http_response("405 Method Not Allowed", "text/plain", b"GET only")
        elif path == "/api/nodes":
            body = json.dumps(snapshot(), ensure_ascii=False).encode()
            resp = _http_response("200 OK", "application/json; charset=utf-8", body)
        elif path in ("/", "/index.html"):
            resp = _http_response("200 OK", "text/html; charset=utf-8", STATUS_PAGE.encode())
        else:
            resp = _http_response("404 Not Found", "text/plain", b"not found")
        writer.write(resp)
        await writer.drain()
    except (asyncio.TimeoutError, ConnectionError, ValueError):
        pass
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def main():
    server = await asyncio.start_server(handle_connection, host="::", port=PORT, reuse_address=True)
    status_server = None
    if STATUS_PORT:
        status_server = await asyncio.start_server(handle_status, host=STATUS_HOST, port=STATUS_PORT,
                                                   reuse_address=True)
        logger.info("Podglad na http://%s:%d/", STATUS_HOST, STATUS_PORT)
    cleanup = asyncio.create_task(cleanup_task())
    logger.info("Directory na [::]:%d, TTL=%ds", PORT, TTL)
    try:
        async with server:
            await server.serve_forever()
    finally:
        cleanup.cancel()
        if status_server:
            status_server.close()


if __name__ == "__main__":
    asyncio.run(main())