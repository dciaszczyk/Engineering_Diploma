import re
import matplotlib.pyplot as plt
import numpy as np

# ---------------- PARSER ----------------
def parse(path='wyniki.txt'):
    with open(path, encoding='utf-8') as f:
        text = f.read()

    parts = re.split(r'^=== (.+?) ===$', text, flags=re.MULTILINE)

    data = {}
    for i in range(1, len(parts), 2):
        title = parts[i].strip()
        body  = parts[i + 1]

        if title in ('koniec', 'ProtocolBenchmark'):
            continue

        name = title.split('(')[0].strip()
        if name == 'OnionRouting':
            name = 'Onion'

        m = re.search(r'zestawienie połączenia:\s*([\d.]+)\s*ms', body)
        setup = float(m.group(1)) if m else None

        sizes, rtt, link, eff = [], [], [], []
        for line in body.splitlines():
            m = re.match(r'\s*(\d+)\s+B\s*\|\s*(.*)', line)
            if not m:
                continue
            size = int(m.group(1))
            rest = m.group(2)

            if 'pominięto' in rest:
                sizes.append(size); rtt.append(None); link.append(None); eff.append(None)
                continue

            m_r = re.search(r'RTT min/śr/maks\s+[\d.]+\s*/\s*([\d.]+)', rest)
            m_l = re.search(r'łącze.*?=\s*(\d+)\s*B', rest)
            m_e = re.search(r'dane\s+\d+\s*B\s*=\s*([\d.]+)%', rest)

            sizes.append(size)
            rtt.append(float(m_r.group(1)) if m_r else None)
            link.append(int(m_l.group(1)) if m_l else None)
            eff.append(float(m_e.group(1)) if m_e else None)

        m_ov = re.search(r'narzut stały[^:]*:\s*(\d+)\s*B', body)
        fixed_overhead = int(m_ov.group(1)) if m_ov else None

        data[name] = dict(setup=setup, sizes=sizes, rtt=rtt,
                          link=link, eff=eff, fixed_overhead=fixed_overhead)

    return data


# ---------------- LOAD + UZUPEŁNIENIE ONION ----------------
data = parse('wyniki.txt')

ONION_SETUP, ONION_RTT, ONION_E2E = 672.0, 60.0, 111.0

if 'Onion' in data:
    data['Onion']['setup'] = ONION_SETUP
    # RTT zmierzony osobno → 60 ms, ale tylko dla wierszy, które nie są „pominięto”
    data['Onion']['rtt'] = [
        ONION_RTT if (r is None and l is not None) else r
        for r, l in zip(data['Onion']['rtt'], data['Onion']['link'])
    ]

# ---------------- WYKRESY ----------------
protocols = list(data.keys())
colors    = plt.get_cmap('tab10').colors[:len(protocols)]
sizes     = data[protocols[0]]['sizes']
x         = np.arange(len(sizes))
xlabels   = [f'{s} B' for s in sizes]

def grouped_bars(ax, key, ylabel, title, fname, ylim=None, log=False):
    w = 0.8 / len(protocols)
    off = (len(protocols) - 1) * w / 2
    for i, p in enumerate(protocols):
        vals = data[p][key]
        xs = [x[j] + i*w - off for j, v in enumerate(vals) if v is not None]
        ys = [v for v in vals if v is not None]
        ax.bar(xs, ys, w, label=p, color=colors[i])
    ax.set_xticks(x); ax.set_xticklabels(xlabels)
    ax.set_xlabel('Rozmiar ładunku'); ax.set_ylabel(ylabel)
    ax.set_title(title)
    if ylim: ax.set_ylim(*ylim)
    if log:  ax.set_yscale('log')
    ax.legend(ncol=2, fontsize=9); ax.grid(axis='y', alpha=0.3)
    plt.tight_layout(); plt.savefig(fname, dpi=150); plt.close()

# 1) Zestawienie
fig, ax = plt.subplots(figsize=(10, 6))
vals = [data[p]['setup'] for p in protocols]
bars = ax.bar(protocols, vals, color=colors)
ax.set_yscale('log'); ax.set_ylabel('Czas (ms, skala log)')
ax.set_title('Czas zestawienia połączenia / obwodu')
for b, v in zip(bars, vals):
    if v is not None:
        ax.text(b.get_x() + b.get_width()/2, v, f'{v:g} ms',
                ha='center', va='bottom', fontsize=9)
ax.grid(axis='y', alpha=0.3)
plt.tight_layout(); plt.savefig('chart1_setup.png', dpi=150); plt.close()

# 2) RTT
fig, ax = plt.subplots(figsize=(11, 6))
grouped_bars(ax, 'rtt', 'Średni RTT (ms)', 'RTT wg rozmiaru ładunku', 'chart2_rtt.png')

# 3) Narzut stały
fig, ax = plt.subplots(figsize=(10, 6))
vals = [data[p]['fixed_overhead'] for p in protocols]
bars = ax.bar(protocols, vals, color=colors)
ax.set_ylabel('Bajty / wymianę'); ax.set_title('Narzut stały (bez ładunku) — góra + dół')
for b, v in zip(bars, vals):
    if v is not None:
        ax.text(b.get_x() + b.get_width()/2, v, f'{v} B', ha='center', va='bottom')
ax.grid(axis='y', alpha=0.3)
plt.tight_layout(); plt.savefig('chart3_overhead.png', dpi=150); plt.close()

# 4) Efektywność
fig, ax = plt.subplots(figsize=(11, 6))
grouped_bars(ax, 'eff', 'Udział danych (%)',
             'Efektywność — dane / łącze', 'chart4_efficiency.png', ylim=(0, 100))

# 5) Łącze
fig, ax = plt.subplots(figsize=(11, 6))
grouped_bars(ax, 'link', 'Bajty łącza (góra + dół)',
             'Łącze wg rozmiaru ładunku', 'chart5_link.png')

# 6) Onion — rozbicie czasów (suplement)
fig, ax = plt.subplots(figsize=(8, 5))
labels = ['Zestawienie obwodu', '1 RTT', 'E2E']
vals   = [ONION_SETUP, ONION_RTT, ONION_E2E]
bars   = ax.bar(labels, vals, color='#8c564b')
ax.set_ylabel('Czas (ms)'); ax.set_title('OnionRouting — rozbicie czasów')
for b, v in zip(bars, vals):
    ax.text(b.get_x() + b.get_width()/2, v, f'{v:g} ms', ha='center', va='bottom')
ax.grid(axis='y', alpha=0.3)
plt.tight_layout(); plt.savefig('chart6_onion.png', dpi=150); plt.close()

print('OK — zapisano 6 wykresów.')