#!/usr/bin/env python3
"""
visualize.py - proste wizualizacje komunikacji z pliku pcap.

Użycie:
    python visualize.py <plik.pcap> [katalog_wyjsciowy] [opcje]

Wynik (tylko to, co naprawdę potrzebne):
    01_graph.png      graf komunikacji (kto z kim gada, ile pakietów)
    02_matrix.png     macierz src -> dst (kto do kogo wysyła)
    03_sequence.png   diagram sekwencji (kolejność pakietów w czasie)
    04_traffic.png    ruch w czasie (wg protokołu)
    flows.csv         tabela par hostów
    report.txt        krótki raport tekstowy

Etykiety (--labels):
    JSON z mapowaniem IP <-> nazwa. Obie kolejności działają:
        {"fd00::1": "router", "fd00::2": "sensor"}
        {"router": "fd00::1", "sensor": "fd00::2"}
    Można też zagnieździć pod kluczem "map".
    Adresy IPv6 są normalizowane (wielkość liter, skrócony/pełny zapis).

requirements: numpy, pandas, matplotlib, networkx, scapy
"""

import argparse
import ipaddress
import json
import os
from collections import Counter

import numpy as np
import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import networkx as nx
from scapy.all import rdpcap, IP, IPv6, TCP, UDP, ICMP, ARP, Ether

plt.rcParams["font.size"] = 10


# ------------------------------------------------------------------ #
# Narzędzia
# ------------------------------------------------------------------ #
def norm(x):
    """Normalizacja adresu (IPv6/IPv4 -> postać skrócona, małe litery)."""
    s = str(x).strip()
    try:
        return ipaddress.ip_address(s).compressed.lower()
    except ValueError:
        return s.lower()


def is_ip(x):
    try:
        ipaddress.ip_address(str(x).strip())
        return True
    except ValueError:
        return False


def short(x, n=22):
    """Skraca długie nieopisane adresy tylko na potrzeby wykresu."""
    s = str(x)
    return s if len(s) <= n else s[:7] + "…" + s[-12:]


def is_noise_ip(ip):
    """Szum: link-local, multicast, loopback, unspecified."""
    if ip is None or pd.isna(ip):
        return True
    s = str(ip).lower()
    if s.startswith("fe80:") or s.startswith("ff"):
        return True
    if s in ("::1", "::"):
        return True
    if s.startswith(("169.254.", "224.", "239.")) or s == "255.255.255.255":
        return True
    return False


def add_pair(df):
    a = df["src"].astype(str).values
    b = df["dst"].astype(str).values
    mask = a <= b
    df["pair"] = list(zip(np.where(mask, a, b), np.where(mask, b, a)))
    return df


def top_nodes(df, n):
    """n najbardziej aktywnych węzłów (src + dst)."""
    return list(pd.concat([df["src"], df["dst"]]).value_counts().head(n).index)


def match_tokens(df, tokens):
    """Maska: wiersze, gdzie src/dst pasuje do tokena (nazwa LUB surowy IP)."""
    toks = set()
    for t in tokens:
        toks.add(t)
        toks.add(norm(t))
    s = df["src"].isin(toks) | df["src_ip"].isin(toks)
    d = df["dst"].isin(toks) | df["dst_ip"].isin(toks)
    return s, d


# ------------------------------------------------------------------ #
# 1. Wczytanie pcap -> DataFrame
# ------------------------------------------------------------------ #
def load_pcap(pcap_path):
    print(f"[*] Wczytuję {pcap_path} ...")
    packets = rdpcap(pcap_path)
    print(f"[*] Pakietów: {len(packets)}")

    rows = []
    for i, pkt in enumerate(packets):
        row = {"index": i, "time": float(pkt.time), "size": len(pkt),
               "src": None, "dst": None, "dport": None,
               "proto_name": "Other", "ip_version": None,
               "pkt_class": "other"}

        ip_layer = None
        if IP in pkt:
            ip_layer = pkt[IP]
            row.update(src=ip_layer.src, dst=ip_layer.dst, ip_version=4)
        elif IPv6 in pkt:
            ip_layer = pkt[IPv6]
            row.update(src=ip_layer.src, dst=ip_layer.dst, ip_version=6)

        if ip_layer is not None:
            if TCP in pkt:
                t = pkt[TCP]
                plen = len(bytes(t.payload))
                row.update(dport=t.dport, proto_name="TCP")
                ctrl = t.flags.S or t.flags.F or t.flags.R or plen == 0
                row["pkt_class"] = "control" if ctrl else "data"
            elif UDP in pkt:
                u = pkt[UDP]
                plen = len(bytes(u.payload))
                row.update(dport=u.dport, proto_name="UDP")
                row["pkt_class"] = "data" if plen > 0 else "control"
            elif ICMP in pkt:
                row.update(proto_name="ICMP", pkt_class="control")
            elif row["ip_version"] == 6:
                row.update(proto_name="ICMPv6/other", pkt_class="control")
            else:
                row.update(proto_name=f"IP-{ip_layer.proto}")
        elif ARP in pkt:
            row.update(src=pkt[ARP].psrc, dst=pkt[ARP].pdst,
                       proto_name="ARP", pkt_class="control")
        elif Ether in pkt:
            row.update(src=pkt[Ether].src, dst=pkt[Ether].dst,
                       proto_name="Ethernet")
        rows.append(row)

    df = pd.DataFrame(rows)
    df["src_ip"] = df["src"]          # surowe adresy (src/dst mogą dostać etykiety)
    df["dst_ip"] = df["dst"]
    return df


# ------------------------------------------------------------------ #
# 2. Etykiety
# ------------------------------------------------------------------ #
def load_labels(path, known_ips):
    """
    Zwraca {znormalizowane_IP: nazwa}. Rozpoznaje kierunek wpisu
    (IP->nazwa albo nazwa->IP) na podstawie tego, co jest w pcap.
    """
    if not path:
        return {}
    with open(path, encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict) and isinstance(data.get("map"), dict):
        data = data["map"]
    if not isinstance(data, dict):
        raise ValueError("plik z etykietami musi być obiektem JSON {...}")

    mapping, skipped = {}, []
    for k, v in data.items():
        nk, nv = norm(k), norm(v)
        if nk in known_ips:
            mapping[nk] = str(v)
        elif nv in known_ips:
            mapping[nv] = str(k)
        elif is_ip(k):                 # IP spoza pcap – i tak zapamiętaj
            mapping[nk] = str(v)
        elif is_ip(v):
            mapping[nv] = str(k)
        else:
            skipped.append(k)

    hit = sum(1 for ip in mapping if ip in known_ips)
    print(f"[*] Etykiety: {len(data)} wpisów, {hit} pasuje do adresów z pcap")
    if skipped:
        print(f"[!] Pominięto wpisy bez rozpoznawalnego IP: {skipped[:5]}")
    if hit == 0:
        ex = sorted(known_ips)[:5]
        print("[!] ŻADEN adres z etykiet nie występuje w pcap. "
              f"Przykładowe adresy z pcap: {ex}")
        print("    (sprawdź literówki; użyj --list-ips, żeby zobaczyć adresy)")
    return mapping


def apply_labels(df, mapping):
    if not mapping:
        return df
    df = df.copy()
    for col in ("src", "dst"):
        raw = df[col + "_ip"]
        lab = {ip: mapping[norm(ip)] for ip in raw.dropna().unique()
               if norm(ip) in mapping}
        df[col] = raw.map(lab).fillna(raw)
    return df


# ------------------------------------------------------------------ #
# 3. Wizualizacje (4 sztuki)
# ------------------------------------------------------------------ #
def viz_graph(df, outdir, max_nodes=25):
    """Graf komunikacji: grubość krawędzi = liczba pakietów."""
    nodes = top_nodes(df, max_nodes)
    d = df[df["src"].isin(nodes) & df["dst"].isin(nodes) & (df["src"] != df["dst"])]
    edges = Counter(d["pair"])
    if not edges:
        return
    G = nx.Graph()
    for (a, b), c in edges.items():
        G.add_edge(a, b, weight=c)

    n = G.number_of_nodes()
    pos = nx.spring_layout(G, k=2.0 / np.sqrt(n), iterations=200, seed=42)
    traffic = pd.concat([d["src"], d["dst"]]).value_counts()
    wmax = max(edges.values())

    fig, ax = plt.subplots(figsize=(13, 9))
    for u, v, w in G.edges(data="weight"):
        ax.plot([pos[u][0], pos[v][0]], [pos[u][1], pos[v][1]],
                color="gray", alpha=0.55, lw=0.8 + 5 * w / wmax, zorder=1)
    sizes = [150 + 700 * traffic[x] / traffic.max() for x in G.nodes()]
    xs = [pos[x][0] for x in G.nodes()]
    ys = [pos[x][1] for x in G.nodes()]
    ax.scatter(xs, ys, s=sizes, c="#7fb2e5", edgecolors="black", zorder=2)

    # nazwy węzłów: nad węzłem, na białym tle
    for x, sz in zip(G.nodes(), sizes):
        off = np.sqrt(sz) / 2 + 4          # odsunięcie = promień węzła + margines
        ax.annotate(short(x), pos[x], xytext=(0, off), textcoords="offset points",
                    ha="center", va="bottom", fontsize=9, zorder=4,
                    bbox=dict(boxstyle="round,pad=0.2", fc="white",
                              ec="none", alpha=0.85))
    # liczby pakietów tylko na najgrubszych krawędziach (reszta = bałagan)
    for (u, v), w in Counter({(u, v): w for u, v, w in
                              G.edges(data="weight")}).most_common(12):
        mid = ((pos[u][0] + pos[v][0]) / 2, (pos[u][1] + pos[v][1]) / 2)
        ax.text(mid[0], mid[1], str(w), fontsize=8, ha="center", va="center",
                zorder=5, bbox=dict(boxstyle="round,pad=0.15", fc="#fff8c4",
                                    ec="none", alpha=0.9))

    note = f", top {max_nodes} węzłów" if len(set(df["src"]) | set(df["dst"])) > max_nodes else ""
    ax.set_title(f"Graf komunikacji ({len(d)} pakietów{note}; "
                 "rozmiar węzła = ruch, grubość = pakiety)")
    ax.margins(0.12)
    ax.axis("off")
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "01_graph.png"), dpi=130)
    plt.close(fig)


def viz_matrix(df, outdir, max_nodes=20):
    """Macierz src (wiersze) -> dst (kolumny)."""
    nodes = top_nodes(df, max_nodes)
    M = (pd.crosstab(df["src"], df["dst"])
         .reindex(index=nodes, columns=nodes, fill_value=0))
    if M.values.sum() == 0:
        return
    n = len(nodes)
    labels = [short(x) for x in nodes]
    side = max(6, 0.55 * n + 3)
    fig, ax = plt.subplots(figsize=(side + 1, side))
    im = ax.imshow(M.values, cmap="Blues",
                   norm=matplotlib.colors.PowerNorm(0.5))
    ax.set_xticks(range(n)); ax.set_xticklabels(labels, rotation=60, ha="right")
    ax.set_yticks(range(n)); ax.set_yticklabels(labels)
    if n <= 15:
        vmax = M.values.max()
        for i in range(n):
            for j in range(n):
                v = M.values[i, j]
                if v:
                    ax.text(j, i, str(v), ha="center", va="center", fontsize=8,
                            color="white" if v > 0.5 * vmax else "black")
    ax.set_xlabel("odbiorca (dst)"); ax.set_ylabel("nadawca (src)")
    ax.set_title("Kto do kogo wysyła (liczba pakietów)")
    fig.colorbar(im, ax=ax, shrink=0.8, label="pakiety")
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "02_matrix.png"), dpi=130)
    plt.close(fig)


def viz_sequence(df, outdir, max_events=60, t_start=None, t_end=None,
                 max_nodes=12):
    """Diagram sekwencji: strzałki src -> dst w czasie (próbkowane)."""
    d = df
    t0 = d["time"].min()
    if t_start is not None:
        d = d[d["time"] - t0 >= t_start]
    if t_end is not None:
        d = d[d["time"] - t0 <= t_end]
    if d.empty:
        return
    nodes = top_nodes(d, max_nodes)
    d = d[d["src"].isin(nodes) & d["dst"].isin(nodes) & (d["src"] != d["dst"])]
    if d.empty:
        return

    max_events = max_events or 60
    if len(d) > max_events:
        d = d.iloc[np.linspace(0, len(d) - 1, max_events).astype(int)]
        note = f"{max_events} próbkowanych pakietów"
    else:
        note = f"{len(d)} pakietów"

    used = [x for x in nodes if x in set(d["src"]) | set(d["dst"])]
    y = {ip: i for i, ip in enumerate(used)}
    tmin = d["time"].min()
    span = max(d["time"].max() - tmin, 1e-9)

    fig, ax = plt.subplots(figsize=(14, max(3.5, 0.6 * len(used) + 1.5)))
    for ip, yy in y.items():
        ax.axhline(yy, color="lightgray", lw=0.8, zorder=0)
    for r in d.itertuples():
        t = r.time - tmin
        ax.annotate("", xy=(t, y[r.dst]), xytext=(t, y[r.src]),
                    arrowprops=dict(arrowstyle="->", color="steelblue",
                                    alpha=0.8, lw=1.1))
    ax.set_xlim(-0.02 * span, 1.02 * span)
    ax.set_yticks(range(len(used)))
    ax.set_yticklabels([short(x) for x in used])
    ax.invert_yaxis()
    ax.set_xlabel("czas od początku (s)")
    ax.set_title(f"Diagram sekwencji – {note}, {len(used)} węzłów")
    ax.grid(axis="x", alpha=0.3)
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "03_sequence.png"), dpi=130)
    plt.close(fig)


def viz_traffic(df, outdir, nbins=60):
    """Ruch w czasie, słupki skumulowane wg protokołu."""
    if len(df) < 2:
        return
    t = df["time"] - df["time"].min()
    dur = max(t.max(), 1e-9)
    bins = np.linspace(0, dur, nbins + 1)
    centers = 0.5 * (bins[:-1] + bins[1:])
    width = dur / nbins

    top = list(df["proto_name"].value_counts().head(5).index)
    proto = df["proto_name"].where(df["proto_name"].isin(top), "Other")
    groups = top + (["Other"] if (proto == "Other").any() else [])

    fig, axes = plt.subplots(2, 1, figsize=(13, 7), sharex=True)
    for ax, weights, ylabel in [(axes[0], None, "pakiety"),
                                (axes[1], df["size"].values, "bajty")]:
        bottom = np.zeros(nbins)
        for g in groups:
            m = (proto == g).values
            h, _ = np.histogram(t[m], bins=bins,
                                weights=None if weights is None else weights[m])
            ax.bar(centers, h, width=width, bottom=bottom, label=g)
            bottom += h
        ax.set_ylabel(ylabel)
    axes[0].set_title("Ruch w czasie")
    axes[0].legend(fontsize=8, ncol=len(groups))
    axes[1].set_xlabel("czas od początku (s)")
    fig.tight_layout()
    fig.savefig(os.path.join(outdir, "04_traffic.png"), dpi=130)
    plt.close(fig)


# ------------------------------------------------------------------ #
# 4. CSV + raport
# ------------------------------------------------------------------ #
def export_flows_csv(df, outdir):
    g = df.groupby("pair").agg(
        packets=("index", "count"), bytes=("size", "sum"),
        t_min=("time", "min"), t_max=("time", "max"))
    g["duration"] = g["t_max"] - g["t_min"]
    g.insert(0, "host_a", [p[0] for p in g.index])
    g.insert(1, "host_b", [p[1] for p in g.index])
    g.reset_index(drop=True).sort_values("packets", ascending=False) \
        .to_csv(os.path.join(outdir, "flows.csv"), index=False)


def write_report(df, outdir):
    with open(os.path.join(outdir, "report.txt"), "w", encoding="utf-8") as f:
        f.write("RAPORT KOMUNIKACJI PCAP\n" + "=" * 40 + "\n")
        f.write(f"Pakietów: {len(df)}\nBajtów:   {df['size'].sum():,}\n")
        f.write(f"Czas:     {df['time'].max() - df['time'].min():.2f} s\n")
        f.write(f"Węzłów:   {len(set(df['src']) | set(df['dst']))}\n")
        f.write(f"Protokoły: {dict(df['proto_name'].value_counts())}\n\n")
        f.write("Top 10 nadawców:\n")
        for ip, n in df["src"].value_counts().head(10).items():
            f.write(f"  {ip}: {n}\n")
        f.write("\nTop 10 odbiorców:\n")
        for ip, n in df["dst"].value_counts().head(10).items():
            f.write(f"  {ip}: {n}\n")
        f.write("\nTop 10 par:\n")
        for (a, b), n in Counter(df["pair"]).most_common(10):
            f.write(f"  {a} <-> {b}: {n}\n")


def safe(func, *args, **kwargs):
    try:
        func(*args, **kwargs)
        print(f"  [OK]   {func.__name__}")
    except Exception as e:
        print(f"  [FAIL] {func.__name__}: {e}")


def run_all(df, outdir, args, seq_tokens):
    os.makedirs(outdir, exist_ok=True)
    df = add_pair(df.copy())

    seq_df = df
    if seq_tokens:
        s, d = match_tokens(df, seq_tokens)
        seq_df = df[s & d]

    safe(viz_graph, df, outdir)
    safe(viz_matrix, df, outdir)
    safe(viz_sequence, seq_df, outdir, max_events=args.max_events,
         t_start=args.time_start, t_end=args.time_end)
    safe(viz_traffic, df, outdir)
    safe(export_flows_csv, df, outdir)
    safe(write_report, df, outdir)


# ------------------------------------------------------------------ #
# 5. Main
# ------------------------------------------------------------------ #
def main():
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("outdir", nargs="?", default="pcap_viz_output")
    ap.add_argument("--labels", help="JSON z mapowaniem IP <-> nazwa (obie "
                                     "kolejności działają)")
    ap.add_argument("--ips", help="tylko diagram sekwencji: ogranicz do tych "
                                  "węzłów (IP lub nazwy, po przecinku)")
    ap.add_argument("--exclude-ips", help="wyklucz węzły (IP lub nazwy, "
                                          "po przecinku)")
    ap.add_argument("--both-variants", action="store_true",
                    help="dwa zestawy: with_special / without_special "
                         "(wymaga --exclude-ips)")
    ap.add_argument("--max-events", type=int, default=60,
                    help="maks. strzałek na diagramie sekwencji (domyślnie 60)")
    ap.add_argument("--time-start", type=float)
    ap.add_argument("--time-end", type=float)
    ap.add_argument("--packet-class", choices=["all", "data", "control"],
                    default="all")
    ap.add_argument("--drop-noise", action="store_true",
                    help="tylko IPv6 bez link-local/multicast/loopback")
    ap.add_argument("--list-ips", action="store_true",
                    help="wypisz unikalne adresy i zakończ (do budowy labels.json)")
    args = ap.parse_args()

    df = load_pcap(args.pcap)
    if df.empty:
        return

    if args.drop_noise:
        mask = ((df["ip_version"] == 6) & ~df["src"].apply(is_noise_ip)
                & ~df["dst"].apply(is_noise_ip))
        print(f"[*] --drop-noise: {int(mask.sum())}/{len(df)} pakietów zostaje")
        df = df[mask].reset_index(drop=True)

    if args.packet_class != "all":
        df = df[df["pkt_class"] == args.packet_class].reset_index(drop=True)
        print(f"[*] --packet-class {args.packet_class}: {len(df)} pakietów")

    # wizualizacje komunikacji wymagają obu końców
    df = df.dropna(subset=["src", "dst"]).reset_index(drop=True)
    if df.empty:
        print("[!] Brak pakietów po filtrach.")
        return

    if args.list_ips:
        ips = sorted(set(df["src"]) | set(df["dst"]))
        print(f"[*] Unikalne adresy ({len(ips)}):")
        for ip in ips:
            print(f"  {ip}   src={int((df['src'] == ip).sum()):>6}  "
                  f"dst={int((df['dst'] == ip).sum()):>6}")
        return

    known = {norm(x) for x in set(df["src_ip"]) | set(df["dst_ip"])}
    df = apply_labels(df, load_labels(args.labels, known))

    split = lambda s: [x.strip() for x in s.split(",") if x.strip()] if s else []
    seq_tokens = split(args.ips)
    exclude = split(args.exclude_ips)

    def without(frame):
        s, d = match_tokens(frame, exclude)
        out = frame[~s & ~d].reset_index(drop=True)
        print(f"[*] Wykluczono {exclude}: {len(frame)} -> {len(out)} pakietów")
        return out

    if args.both_variants and exclude:
        print("\n=== WARIANT Z (wszystkie węzły) ===")
        run_all(df, os.path.join(args.outdir, "with_special"), args, seq_tokens)
        df_wo = without(df)
        if df_wo.empty:
            print("[!] Po wykluczeniu nie ma pakietów.")
            return
        print("\n=== WARIANT BEZ ===")
        run_all(df_wo, os.path.join(args.outdir, "without_special"),
                args, seq_tokens)
    else:
        if exclude:
            df = without(df)
            if df.empty:
                print("[!] Po wykluczeniu nie ma pakietów.")
                return
        run_all(df, args.outdir, args, seq_tokens)

    print(f"\n[✓] Gotowe. Wyniki w: {args.outdir}/")


if __name__ == "__main__":
    main()