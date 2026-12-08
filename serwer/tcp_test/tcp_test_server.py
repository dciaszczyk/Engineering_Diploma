#!/usr/bin/env python3
"""Miniserwer TCP (IPv6) do testowania biblioteki RelayConnection z SelfTest.ino.

Uruchomienie:  python3 tcp_test_server.py [port] [adres_bind]
               domyslnie port 9100, adres "::" (IPv6, na Linuksie/Windows tez IPv4)

Protokol: ramka = [op:1][len:1][payload:len]
  'E' payload          -> odpowiada ta sama ramka (echo)
  'C'                  -> serwer zamyka polaczenie (od swojej strony)
  'S' [n][interwal*10ms]-> serwer sam wysyla n ramek 'S' z licznikiem uint32 BE
                          (0,1,2,...), niezaleznie od dalszego ruchu klienta
  'I'                  -> ramka 'I' z tekstem "aktywne,zamkniete_grzecznie,wszystkie"
Nieznany op -> serwer zamyka polaczenie.

"zamkniete_grzecznie" = klient wyslal FIN (shutdown write) miedzy ramkami.
"""
import asyncio
import struct
import sys

stats = {"active": 0, "graceful": 0, "total": 0}


def frame(op: bytes, payload: bytes = b"") -> bytes:
    return op + bytes([len(payload)]) + payload


async def push(writer: asyncio.StreamWriter, n: int, interval: float) -> None:
    try:
        for i in range(n):
            writer.write(frame(b"S", struct.pack(">I", i)))
            await writer.drain()
            await asyncio.sleep(interval)
    except Exception:
        pass  # klient poszedl sobie w trakcie


async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    stats["active"] += 1
    stats["total"] += 1
    peer = writer.get_extra_info("peername")
    tasks = []
    how = "?"
    print(f"+ {peer[0]}:{peer[1]}  (aktywne: {stats['active']})")
    try:
        while True:
            try:
                hdr = await reader.readexactly(2)
            except asyncio.IncompleteReadError as e:
                if not e.partial:
                    stats["graceful"] += 1
                    how = "klient zamknal grzecznie (FIN)"
                else:
                    how = "klient urwal w polowie ramki"
                break
            op, ln = hdr[0:1], hdr[1]
            payload = await reader.readexactly(ln) if ln else b""

            if op == b"E":
                writer.write(frame(b"E", payload))
                await writer.drain()
            elif op == b"C":
                how = "serwer zamyka na zadanie klienta"
                break
            elif op == b"S" and ln == 2:
                tasks.append(asyncio.create_task(push(writer, payload[0], payload[1] / 100)))
            elif op == b"I":
                text = f"{stats['active']},{stats['graceful']},{stats['total']}"
                writer.write(frame(b"I", text.encode()))
                await writer.drain()
            else:
                how = f"nieznany op {op!r}"
                break
    except (ConnectionError, asyncio.IncompleteReadError) as e:
        how = f"blad polaczenia: {e!r}"
    finally:
        for t in tasks:
            t.cancel()
        stats["active"] -= 1
        print(f"- {peer[0]}:{peer[1]}  {how}  (aktywne: {stats['active']})")
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass


async def main(port: int, host: str) -> None:
    server = await asyncio.start_server(handle, host, port, reuse_address=True)
    print(f"Serwer testowy TCP nasluchuje na [{host}]:{port}")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main(int(sys.argv[1]) if len(sys.argv) > 1 else 9100,
                         sys.argv[2] if len(sys.argv) > 2 else "::"))
    except KeyboardInterrupt:
        pass
