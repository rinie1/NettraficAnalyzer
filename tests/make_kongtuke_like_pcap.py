#!/usr/bin/env python3
"""Реконструкция трафика KongTuke/ClickFix для регрессионного теста.

Это НЕ оригинальный PCAP. Точные значения взяты из отчёта программы по
2026-09-11-traffic-analysis-exercise.pcap (интервалы 1 с), остальное — правдоподобный
фон: C2-маяк раз в ~10 с, DNS раз в 48 с, умеренные TLS-сессии.
Режим --inject добавляет настоящий flood, чтобы проверить, что детектор не «ослеп».
Использование: make_kongtuke_like_pcap.py out.pcap [--inject syn|udp|icmp]
"""
import random, struct, sys, datetime

KNOWN = {  # интервал(1-based): (пакеты, udp, "syn"-флаги по старому подсчёту, средний размер, источников)
    1: (366, 46, 4, 160, 6), 2: (785, 31, 6, 200, 6), 3: (698, 21, 2, 200, 6),
    5: (205, 20, 2, 150, 5), 9: (136, 43, 0, 150, 4), 10: (114, 103, 0, 200, 3),
    40: (1678, 0, 2, 600, 6), 41: (88, 25, 2, 120, 4), 44: (1601, 0, 0, 700, 2),
    45: (7256, 0, 0, 780, 2), 53: (11474, 0, 0, 790, 2), 54: (15209, 0, 0, 790, 2),
    55: (14993, 0, 0, 790, 2), 56: (5761, 0, 0, 790, 2), 185: (562, 0, 28, 150, 8),
    241: (955, 0, 0, 500, 2), 973: (207, 0, 26, 120, 10), 977: (249, 108, 14, 140, 9),
    980: (45, 43, 0, 150, 5), 982: (74, 47, 4, 150, 6),
}
TOTAL_PACKETS = 73774   # из сводки: среднее 58.09 × 1270
DURATION = 1270

CLIENT = bytes([10, 9, 11, 135])
def ip(a, b, c, d): return bytes([a, b, c, d])

def checksum_free_packet(src, dst, proto, size, tcp_flags=0x10):
    l4 = {6: 20, 17: 8, 1: 8}[proto]
    size = max(size, 14 + 20 + l4)
    eth = b"\x08\xd4\x0c\x7a\x29\x1e" + b"\x00\x11\x22\x33\x44\x55" + b"\x08\x00"
    iph = struct.pack("!BBHHHBBH4s4s", 0x45, 0, size - 14, 0, 0, 64, proto, 0, src, dst)
    if proto == 6:
        l4h = struct.pack("!HHIIBBHHH", 50000, 443, 0, 0, 0x50, tcp_flags, 8192, 0, 0)
    elif proto == 17:
        l4h = struct.pack("!HHHH", 50000, 443, size - 34, 0)
    else:
        l4h = struct.pack("!BBHI", 8, 0, 0, 0)
    return (eth + iph + l4h).ljust(size, b"\x00")

def build(inject):
    rnd = random.Random(2026)
    plan = {t - 1: v for t, v in KNOWN.items()}
    used = sum(v[0] for v in plan.values())
    # C2-маяк ~каждые 10 с, начиная с 20:06:57 (t≈62), по 9 пакетов
    for t in range(62, 1252, 10):
        plan.setdefault(t, (9, 0, 0, 110, 2)); used += plan[t][0] if t not in KNOWN else 0
    # DNS globalcert каждые 48 с (UDP, 2 пакета)
    for t in range(72, DURATION, 48):
        if t not in plan: plan[t] = (2, 2, 0, 90, 2); used += 2
    # остальное — умеренные интервалы (TLS-сессии и т.п.)
    remaining = TOTAL_PACKETS - sum(v[0] for v in plan.values())
    while remaining > 0:
        t = rnd.randrange(11, DURATION)
        if t in plan: continue
        p = min(remaining, rnd.randint(15, 220)); remaining -= p
        plan[t] = (p, 0, 0, 140, 3)

    pkts = []  # (ts, bytes)
    srv = [ip(104, 16, 212, 131), ip(172, 67, 180, 55), ip(10, 9, 11, 2), ip(86, 106, 87, 134)]
    for t, (total, udp, synflags, avg, nsrc) in sorted(plan.items()):
        if avg >= 600:  # крупная передача: пары «данные 1514 Б от сервера» / «ACK 66 Б от клиента»
            f = (avg - 66) / (1514 - 66)
        else:
            f = 0
        syn_pure, syn_ack = synflags // 2, synflags - synflags // 2
        for k in range(total):
            ts = t + (k + 0.5) / total
            if k < udp:
                src = srv[k % nsrc % len(srv)] if k % 2 else CLIENT
                pkt = checksum_free_packet(src, srv[0], 17, rnd.randint(80, 300))
            elif k < udp + syn_pure:
                pkt = checksum_free_packet(CLIENT, srv[k % len(srv)], 6, 66, 0x02)
            elif k < udp + syn_pure + syn_ack:
                pkt = checksum_free_packet(srv[k % len(srv)], CLIENT, 6, 66, 0x12)
            else:
                big = rnd.random() < f if f else rnd.random() < 0.15
                size = 1514 if (f and big) else (66 if f else max(66, int(rnd.gauss(avg, avg * 0.3))))
                src = srv[k % min(nsrc, len(srv))] if (f and big) or (not f and k % 2) else CLIENT
                pkt = checksum_free_packet(src, CLIENT if src != CLIENT else srv[0], 6, size)
            pkts.append((ts, pkt))

    if inject:
        proto, size, flags = {"syn": (6, 60, 0x02), "udp": (17, 512, 0), "icmp": (1, 98, 0)}[inject]
        for t in range(600, 640):
            for k in range(2500):
                src = ip(203, 0, 113 + (k % 4), 1 + (k % 250))
                ts = t + (k + 0.5) / 2500
                pkts.append((ts, checksum_free_packet(src, srv[3], proto, size, flags)))
                if inject == "syn":
                    # Реальный SYN flood: жертва отвечает SYN-ACK на каждый SYN.
                    # Без этого порог «SYN ≥ 70 % TCP» недостижим (~50 %), тест маскирует ошибку.
                    pkts.append((ts, checksum_free_packet(srv[3], src, 6, 60, 0x12)))
    pkts.sort(key=lambda x: x[0])
    return pkts

def main():
    out = sys.argv[1]
    inject = sys.argv[sys.argv.index("--inject") + 1] if "--inject" in sys.argv else None
    base = int(datetime.datetime(2026, 9, 11, 20, 5, 55, tzinfo=datetime.timezone.utc).timestamp())
    with open(out, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ts, p in build(inject):
            sec = int(ts); usec = int((ts - sec) * 1e6)
            f.write(struct.pack("<IIII", base + sec, usec, len(p), len(p)) + p)

if __name__ == "__main__":
    main()
