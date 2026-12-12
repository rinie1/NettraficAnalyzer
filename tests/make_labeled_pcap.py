#!/usr/bin/env python3
"""Размеченный синтетический PCAP для оценки качества методов обнаружения.

Генерирует 300-секундную запись: нормальный фон, легитимное «скачивание»
(объёмный TCP-поток — потенциальный источник ложных срабатываний),
затем UDP-, SYN- и ICMP-flood в известные окна. Рядом с PCAP пишет
метки «interval,attack_type» (0=норма, 1=UDP, 2=ICMP, 3=SYN).

Использование: make_labeled_pcap.py out.pcap out.labels.csv
"""
import random, struct, sys

def pkt(src, dst, proto, size, flags=0x10):
    l4 = {6: 20, 17: 8, 1: 8}[proto]
    size = max(size, 14 + 20 + l4)
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, size - 14, 0, 0, 64, proto, 0, src, dst)
    if proto == 6:
        l4h = struct.pack("!HHIIBBHHH", 40000, 80, 0, 0, 0x50, flags, 8192, 0, 0)
    elif proto == 17:
        l4h = struct.pack("!HHHH", 40000, 80, size - 34, 0)
    else:
        l4h = struct.pack("!BBHI", 8, 0, 0, 0)
    return (eth + iph + l4h).ljust(size, b"\x00")

V = bytes([192, 168, 1, 50])          # жертва
NORM = [bytes([192, 168, 1, 10 + i]) for i in range(5)]  # легитимные хосты
rnd = random.Random(11)

def spoof(base):
    """Случайный поддельный адрес 10.x.x.x"""
    return bytes([10, rnd.randint(0, 255), rnd.randint(0, 255), rnd.randint(1, 254)])

out = []
def emit(t, n, proto, size, src, dst, flags=0x10):
    for k in range(n):
        out.append((t + (k + 0.5) / n, pkt(src, dst, proto, size, flags)))

labels = {}  # секунда -> attack_type
def mark(t0, t1, at):
    for t in range(t0, t1):
        labels[t] = at

for t in range(300):
    labels[t] = 0
    # фон: 15–40 пакетов/с от легитимных хостов
    emit(t, rnd.randint(15, 40), 6, rnd.randint(60, 400), NORM[t % 5], V)
    # лёгкий фоновый UDP/ICMP, чтобы протокольные доли у нормы не были нулевыми
    if t % 3 == 0:
        emit(t, rnd.randint(2, 6), 17, 120, NORM[(t + 1) % 5], V)
    if t % 7 == 0:
        emit(t, rnd.randint(1, 3), 1, 98, NORM[(t + 2) % 5], V)

# 40–46: легитимное скачивание (крупные пакеты, один источник, ~800 пакетов/с)
for t in range(40, 46):
    emit(t, 800, 6, rnd.randint(1200, 1400), NORM[0], V)

# 80–100: UDP flood со спуфингом источников
for t in range(80, 100):
    n = rnd.randint(1200, 2000)
    for _ in range(n):
        out.append((t + rnd.random(), pkt(spoof(None), V, 17, 46)))
    mark(80, 100, 1)

# 130–150: SYN flood (классика: SYN атакующего + SYN-ACK жертвы)
for t in range(130, 150):
    n = rnd.randint(1500, 2200)
    emit(t, n, 6, 60, NORM[4], V, 0x02)
    emit(t, n, 6, 60, V, NORM[4], 0x12)
    mark(130, 150, 3)

# 200–215: ICMP flood
for t in range(200, 215):
    emit(t, rnd.randint(900, 1600), 1, 98, NORM[3], V)
    mark(200, 215, 2)

out.sort(key=lambda x: x[0])
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for ts, p in out:
        s = int(ts)
        f.write(struct.pack("<IIII", 1700000000 + s, int((ts - s) * 1e6), len(p), len(p)) + p)

with open(sys.argv[2], "w") as f:
    f.write("interval,attack_type\n")
    for t in range(300):
        f.write(f"{t + 1},{labels[t]}\n")