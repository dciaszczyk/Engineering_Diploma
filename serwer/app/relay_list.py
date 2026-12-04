"""
Serwer FastAPI: rejestracja relay/serwisów + heartbeat + lista.
Uruchomienie:  uvicorn relay_list:app --host 0.0.0.0 --port 8080
"""
import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import Annotated, Literal

from fastapi import FastAPI, HTTPException, Request
from pydantic import BaseModel, Field, StringConstraints

TTL = int(os.getenv("TTL", "300"))
CLEANUP_INTERVAL = int(os.getenv("CLEANUP_INTERVAL", "30"))

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("directory")

Pub = Annotated[str, StringConstraints(pattern=r"^[0-9a-fA-F]{64}$", to_lower=True)]
Kind = Literal["relay", "service"]

# Jeden wątek asyncio, brak await w sekcjach modyfikujących -> blokada niepotrzebna
nodes: dict[str, dict] = {}


class RegisterRequest(BaseModel):
    port: int = Field(gt=0, lt=65536)
    pub: Pub
    kind: Kind


class HeartbeatRequest(BaseModel):
    pub: Pub


async def cleanup_task():
    while True:
        await asyncio.sleep(CLEANUP_INTERVAL)
        now = time.monotonic()
        expired = [p for p, n in nodes.items() if now - n["last_seen"] > TTL]
        for p in expired:
            del nodes[p]
        if expired:
            logger.info("Usunieto %d martwych wezlow", len(expired))


@asynccontextmanager
async def lifespan(app: FastAPI):
    task = asyncio.create_task(cleanup_task())
    try:
        yield
    finally:
        task.cancel()


app = FastAPI(title="Onion Directory", version="1.0.0", lifespan=lifespan)


@app.get("/")
async def root():
    return {"service": "onion directory", "nodes": len(nodes)}


@app.post("/register")
async def register(body: RegisterRequest, request: Request):
    ip = request.client.host
    nodes[body.pub] = {
        "ip": ip, "port": body.port, "pub": body.pub,
        "kind": body.kind, "last_seen": time.monotonic(),
    }
    logger.info("Zarejestrowano %s:%s (%s)", ip, body.port, body.pub[:12])
    return {"ok": True, "ip": ip}


@app.post("/heartbeat")
async def heartbeat(body: HeartbeatRequest, request: Request):
    node = nodes.get(body.pub)
    if node is None:
        raise HTTPException(404, "wezel niezarejestrowany")
    node["last_seen"] = time.monotonic()
    node["ip"] = request.client.host
    return {"ok": True}


@app.get("/nodes")
async def get_nodes(kind: Kind | None = None):  # zły kind -> automatycznie 422
    now = time.monotonic()
    return [
        {k: n[k] for k in ("ip", "port", "pub", "kind")}
        for n in nodes.values()
        if now - n["last_seen"] <= TTL and (kind is None or n["kind"] == kind)
    ]