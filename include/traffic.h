#ifndef TRAFFIC_H
#define TRAFFIC_H

#include <stddef.h>
#include <stdint.h>

#define MAX_RECORDS 100000

typedef enum {
    ATTACK_NONE = 0,
    ATTACK_UDP_FLOOD = 1,
    ATTACK_ICMP_FLOOD = 2,
    ATTACK_SYN_FLOOD = 3
} AttackType;

typedef struct {
    uint64_t interval;      /* Номер временного интервала */
    uint64_t packets;
    uint64_t tcp;
    uint64_t udp;
    uint64_t icmp;
    uint64_t syn;
    uint64_t synack;        /* SYN-ACK — ответы сервера; в знаменатель доли SYN не входят */
    uint64_t bytes;
    uint64_t unique_ips;
    double src_entropy;     /* эмпирическая энтропия Шеннона source IP, наты (только PCAP) */
    AttackType attack_type; /* Эталонная метка: 0=норма, 1=UDP, 2=ICMP, 3=SYN */
} TrafficRecord;

typedef struct {
    TrafficRecord *records;
    size_t count;
    size_t capacity;
} TrafficDataset;

void dataset_init(TrafficDataset *dataset);
void dataset_free(TrafficDataset *dataset);
int dataset_add(TrafficDataset *dataset, const TrafficRecord *record);

/* Диапазон интервалов, считающийся «нормальным» (база для методов).
   Индексы записей, полуинтервал [begin, end). end == 0 — весь набор. */
typedef struct {
    size_t begin;
    size_t end;
} BaselineRange;

/* Приводит диапазон к реальным границам набора. Возвращает 0, если пусто. */
int baseline_resolve(const TrafficDataset *dataset, BaselineRange range,
                     size_t *begin, size_t *end);
/* Диапазон по номерам интервалов (поле interval), включительно. */
int baseline_from_intervals(const TrafficDataset *dataset, uint64_t first,
                            uint64_t last, BaselineRange *out);

#endif
