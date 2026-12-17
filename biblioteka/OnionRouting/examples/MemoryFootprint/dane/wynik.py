import re
import matplotlib.pyplot as plt
import numpy as np

# ---------------- PARSER ----------------
def parse(path='wyniks3.txt'):
    with open(path, encoding='utf-8') as f:
        text = f.read()

    # sizeof obiektów
    objs = {}
    m = re.search(r'rozmiary obiektów \(sizeof\):(.+)', text)
    if m:
        for name, val in re.findall(r'(\w+)=(\d+)', m.group(1)):
            objs[name] = int(val)

    # wiersze operacji
    ops = []
    for line in text.splitlines():
        m = re.match(
            r'^(.+?)\s+stos\s+(\d+)\s*B\s*\|\s*szczyt sterty\s+(\d+)\s*B'
            r'\s*\|\s*wolne po\s+(\d+)\s*B\s*\|\s*zmiana:\s*(.+)$', line)
        if not m:
            continue
        name       = m.group(1).strip()
        stack      = int(m.group(2))
        peak       = int(m.group(3))
        free       = int(m.group(4))
        change_str = m.group(5).strip()

        if 'bez zmian' in change_str:
            change = 0
        else:
            mc = re.search(r'([+-]?\d+)\s*B', change_str)
            change = int(mc.group(1)) if mc else 0

        # rzeczywista alokacja: (sizeof X B + narzut alokatora Y B)
        m2 = re.search(r'\(sizeof (\d+) B \+ narzut alokatora (\d+) B\)', change_str)
        alloc = (int(m2.group(1)), int(m2.group(2))) if m2 else None

        ops.append(dict(name=name, stack=stack, peak=peak, free=free,
                        change=change, change_str=change_str, alloc=alloc))

    # WiFi
    wifi = {}
    m = re.search(r'WiFi.*?szczyt sterty przy łączeniu\s+(\d+)\s*B'
                  r'\s*\|\s*zajmuje trwale\s+(\d+)\s*B', text)
    if m:
        wifi = dict(peak=int(m.group(1)), permanent=int(m.group(2)))

    # podsumowanie
    summary = {}
    for pattern, key in [
        (r'sterta całkowita:\s+(\d+)',            'total'),
        (r'zajęte przy starcie[^:]*:\s+(\d+)',    'start_used'),
        (r'wolne na końcu:\s+(\d+)',              'end_free'),
        (r'szczyt zajęcia w testach:\s+(\d+)',    'peak_over_start'),
    ]:
        m = re.search(pattern, text)
        if m:
            summary[key] = int(m.group(1))

    # TIME_WAIT zwolnione po 65 s
    m = re.search(r'od zamknięcia zwolniło się dodatkowo\s+(\d+)', text)
    time_wait = int(m.group(1)) if m else 0

    return objs, ops, wifi, summary, time_wait


objs, ops, wifi, summary, time_wait = parse()
print(f"sizeof: {objs}")
print(f"ops: {len(ops)}, wifi: {wifi}")
print(f"summary: {summary}, TIME_WAIT: {time_wait}")

# ---------------- 1) sizeof obiektów ----------------
fig, ax = plt.subplots(figsize=(9, 6))
names = list(objs.keys())
vals  = [objs[n] for n in names]
order = np.argsort(vals)
names = [names[i] for i in order]
vals  = [vals[i] for i in order]
bars  = ax.barh(names, vals, color='#1f77b4')
ax.set_xlabel('sizeof (B)')
ax.set_title('Rozmiary obiektów (sizeof)')
for b, v in zip(bars, vals):
    ax.text(v, b.get_y() + b.get_height()/2, f' {v} B',
            va='center', fontsize=9)
ax.grid(axis='x', alpha=0.3)
plt.tight_layout(); plt.savefig('chart_mem1_objects.png', dpi=150); plt.close()

# ---------------- 2) Stos per operacja ----------------
fig, ax = plt.subplots(figsize=(11, 10))
pairs = sorted(zip([o['name'] for o in ops],
                   [o['stack'] for o in ops]),
               key=lambda x: x[1])
names_s, stacks_s = zip(*pairs)
y = np.arange(len(names_s))
ax.barh(y, stacks_s, color='#2ca02c')
ax.set_yticks(y); ax.set_yticklabels(names_s, fontsize=8)
ax.set_xlabel('Stos (B)')
ax.set_title('Użycie stosu — operacje (rosnąco)')
for i, v in enumerate(stacks_s):
    ax.text(v, i, f' {v} B', va='center', fontsize=8)
ax.grid(axis='x', alpha=0.3)
plt.tight_layout(); plt.savefig('chart_mem2_stack.png', dpi=150); plt.close()

# ---------------- 3) Szczyt vs zmiana trwała ----------------
fig, ax = plt.subplots(figsize=(11, 10))
y = np.arange(len(ops))
peaks   = [o['peak']   for o in ops]
changes = [o['change'] for o in ops]
ax.barh(y - 0.2, peaks,   0.4, label='Szczyt (chwilowy)', color='#ff7f0e')
ax.barh(y + 0.2, changes, 0.4, label='Zmiana (trwała)',   color='#2ca02c')
ax.axvline(0, color='black', linewidth=0.5)
ax.set_yticks(y)
ax.set_yticklabels([o['name'] for o in ops], fontsize=8)
ax.set_xlabel('Bajty')
ax.set_title('Szczyt sterty vs trwała zmiana')
ax.legend()
ax.grid(axis='x', alpha=0.3)
plt.tight_layout(); plt.savefig('chart_mem3_peak_change.png', dpi=150); plt.close()

# ---------------- 4) Zmiana trwała (signed) ----------------
fig, ax = plt.subplots(figsize=(11, 10))
y = np.arange(len(ops))
colors = ['#2ca02c' if c >= 0 else '#d62728' for c in changes]
ax.barh(y, changes, color=colors)
ax.axvline(0, color='black', linewidth=0.5)
ax.set_yticks(y)
ax.set_yticklabels([o['name'] for o in ops], fontsize=8)
ax.set_xlabel('Zmiana pamięci (B)')
ax.set_title('Trwała zmiana pamięci (zielone=alokacja, czerwone=zwolnienie)')
ax.grid(axis='x', alpha=0.3)
plt.tight_layout(); plt.savefig('chart_mem4_change.png', dpi=150); plt.close()

# ---------------- 5) Podział sterty (pie) ----------------
total       = summary['total']
start_used  = summary['start_used']
end_free    = summary['end_free']
new_perm    = total - end_free - start_used

fig, ax = plt.subplots(figsize=(8, 8))
labels = ['Zajęte przy starcie', 'Nowe trwałe po testach', 'Wolne po testach']
sizes  = [start_used, new_perm, end_free]
wedges, texts, autotexts = ax.pie(
    sizes, labels=labels, autopct='%1.1f%%',
    colors=['#1f77b4', '#ff7f0e', '#2ca02c'], startangle=90)
ax.set_title(f'Podział sterty (łącznie {total} B)')
plt.tight_layout(); plt.savefig('chart_mem5_heap_pie.png', dpi=150); plt.close()

# ---------------- 6) WiFi + lwIP ----------------
lwip_listen = next((o['change'] for o in ops if 'nasłuchującego' in o['name']), 0)
lwip_3conn  = next((o['change'] for o in ops if 'pętli zwrotnej' in o['name']), 0)

fig, ax = plt.subplots(figsize=(10, 6))
labels = ['WiFi+IPv6\nszczyt', 'WiFi+IPv6\ntrwałe',
          'lwIP listen\n(trwałe)', 'lwIP 3 conn\n(trwałe)',
          'TIME_WAIT\n(zwolnione po 65s)']
vals   = [wifi['peak'], wifi['permanent'], lwip_listen, lwip_3conn, time_wait]
bar_colors = ['#ff7f0e', '#2ca02c', '#1f77b4', '#1f77b4', '#d62728']
bars = ax.bar(labels, vals, color=bar_colors)
ax.set_ylabel('Bajty')
ax.set_title('WiFi, lwIP i TIME_WAIT — zużycie pamięci')
for b, v in zip(bars, vals):
    ax.text(b.get_x() + b.get_width()/2, v, f'{v} B',
            ha='center', va='bottom', fontsize=9)
ax.grid(axis='y', alpha=0.3)
plt.tight_layout(); plt.savefig('chart_mem6_wifi.png', dpi=150); plt.close()

# ---------------- 7) sizeof vs rzeczywista alokacja ----------------
alloc_rows = []
for o in ops:
    if o['alloc']:
        name = o['name'].replace('new ', '')
        sizeof_v, overhead = o['alloc']
        alloc_rows.append((name, sizeof_v, sizeof_v + overhead))

fig, ax = plt.subplots(figsize=(9, 6))
x        = np.arange(len(alloc_rows))
names_a  = [r[0] for r in alloc_rows]
sizeofs  = [r[1] for r in alloc_rows]
allocs   = [r[2] for r in alloc_rows]
overheads = [a - s for s, a in zip(sizeofs, allocs)]

ax.bar(x, sizeofs,   label='sizeof',          color='#1f77b4')
ax.bar(x, overheads, bottom=sizeofs,
       label='narzut alokatora',              color='#ff7f0e')
ax.set_xticks(x); ax.set_xticklabels(names_a)
ax.set_ylabel('Bajty')
ax.set_title('sizeof vs rzeczywista alokacja (z narzutem alokatora)')
ax.legend()
for i, a in enumerate(allocs):
    ax.text(i, a, f'{a} B', ha='center', va='bottom', fontsize=9)
ax.grid(axis='y', alpha=0.3)
plt.tight_layout(); plt.savefig('chart_mem7_alloc_overhead.png', dpi=150); plt.close()

print('OK — zapisano 7 wykresów.')