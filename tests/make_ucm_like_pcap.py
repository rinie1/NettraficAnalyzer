#!/usr/bin/env python3
"""Реконструкция СТРУКТУРЫ датасета UCM_ESP8266_DDoS (не оригинал!).
Времена сегментов — из описания датасета: SYN 9–47 с, ICMP 88–134 с, UDP 298–328 с;
между ними — паузы и слабый «нормальный» трафик (атаки — больше половины активных интервалов, как в оригинале). Интенсивности придуманы.
Использование: make_ucm_like_pcap.py out.pcap
"""
import random, struct, sys

def pkt(src, dst, proto, size, flags=0x10):
    l4 = {6: 20, 17: 8, 1: 8}[proto]
    size = max(size, 14 + 20 + l4)
    eth = b"\x02\x00\x00\x00\x00\x01" + b"\x02\x00\x00\x00\x00\x02" + b"\x08\x00"
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, size - 14, 0, 0, 64, proto, 0, src, dst)
    if proto == 6: l4h = struct.pack("!HHIIBBHHH", 40000, 80, 0, 0, 0x50, flags, 8192, 0, 0)
    elif proto == 17: l4h = struct.pack("!HHHH", 40000, 80, size - 34, 0)
    else: l4h = struct.pack("!BBHI", 8, 0, 0, 0)
    return (eth + iph + l4h).ljust(size, b"\x00")

A, B, V = bytes([192,168,1,10]), bytes([192,168,1,11]), bytes([192,168,1,50])  # атакующий, ещё хост, жертва
rnd = random.Random(7)
out = []
def emit(t, n, proto, size, src, dst, flags=0x10):
    for k in range(n):
        out.append((t + (k + 0.5) / n, pkt(src, dst, proto, size, flags)))

for t in range(0, 330):
    if t < 9 or 150 <= t < 226:                            # нормальный фон 15–40 пакетов/с; в паузах между атаками тишина
        emit(t, rnd.randint(15, 40), 6, rnd.randint(60, 400), B, V)
    if 9 <= t < 47:                                                                     # SYN flood
        n = rnd.randint(1800, 2600)
        emit(t, n, 6, 60, A, V, 0x02)                                                   # SYN от атакующего
        emit(t, n, 6, 60, V, A, 0x12)                                                   # SYN-ACK от жертвы (как в реальном PCAP)
    if 88 <= t < 134: emit(t, rnd.randint(1000, 3000), 1, 98, A, V)                # ICMP flood
    if 298 <= t < 329:                                                             # UDP flood, нарастает
        n = int(3000 + 6000 * min(1, (t - 298) / 10)); emit(t, n, 17, 46, A, V)
        emit(t, 1100, 1, 70, V, A)                                                 # ICMP port unreachable
    if 150 <= t < 250 and t % 5 == 0: emit(t, 25, 6, 120, A, V)                    # «медленные» атаки

out.sort(key=lambda x: x[0])
with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
    for ts, p in out:
        s = int(ts); f.write(struct.pack("<IIII", 1700000000 + s, int((ts - s) * 1e6), len(p), len(p)) + p)
