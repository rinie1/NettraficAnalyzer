#define _DEFAULT_SOURCE
#include <pcap/pcap.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "pcap_io.h"

#define ETHERTYPE_IPV4 0x0800
#define ETHERTYPE_IPV6 0x86dd
#define ETHERTYPE_VLAN 0x8100
#define ETHERTYPE_QINQ 0x88a8
#define UNIQUE_INITIAL_CAP 1024u

/* Таблица «IP-источник → число пакетов» для ТЕКУГО временного интервала.
   По ней при смене интервала считается эмпирическая энтропия Шеннона
   H = −Σ p·ln p. При переполнении таблицы (больше ~5,7 тыс. уникальных
   источников в интервале) энтропия аппроксимируется ln(числа уникальных IP):
   это верхняя граница, достижимая при равномерном спуфинге. */
#define ENT_SLOTS 8192u

typedef struct {
    uint64_t interval;
    unsigned char address[16];
    unsigned char family; /* 4 или 6 */
    unsigned char used;
} IpSlot;

typedef struct {
    IpSlot *slots;
    size_t capacity;
    size_t count;
} IpSet;

typedef struct {
    unsigned char used;
    unsigned char family;
    unsigned char address[16];
    uint32_t count;
} EntSlot;

typedef struct {
    EntSlot *slots;
    uint64_t cur;      /* индекс интервала, который накапливается сейчас */
    int started;
    int overflow;      /* таблица заполнена — дальше только аппроксимация */
    uint64_t uniq;     /* уникальных источников в текущем интервале */
} EntMap;

static uint16_t read_be16(const unsigned char *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint64_t hash_ip(uint64_t interval, unsigned char family,
                        const unsigned char address[16]) {
    uint64_t h = UINT64_C(1469598103934665603);
    const unsigned char *n = (const unsigned char *)&interval;
    for (size_t i = 0; i < sizeof(interval); ++i) { h ^= n[i]; h *= UINT64_C(1099511628211); }
    h ^= family; h *= UINT64_C(1099511628211);
    size_t len = family == 4 ? 4u : 16u;
    for (size_t i = 0; i < len; ++i) { h ^= address[i]; h *= UINT64_C(1099511628211); }
    return h;
}

static uint64_t hash_addr(unsigned char family, const unsigned char address[16]) {
    uint64_t h = UINT64_C(1469598103934665603) ^ family;
    size_t len = family == 4 ? 4u : 16u;
    for (size_t i = 0; i < len; ++i) { h ^= address[i]; h *= UINT64_C(1099511628211); }
    return h;
}

static int ipset_grow(IpSet *set) {
    size_t cap = set->capacity ? set->capacity * 2 : UNIQUE_INITIAL_CAP;
    if (cap < set->capacity || cap > SIZE_MAX / sizeof(IpSlot)) return 0;
    IpSlot *slots = calloc(cap, sizeof(*slots));
    if (!slots) return 0;
    for (size_t i = 0; i < set->capacity; ++i) {
        IpSlot old = set->slots[i];
        if (!old.used) continue;
        size_t pos = (size_t)hash_ip(old.interval, old.family, old.address) & (cap - 1);
        while (slots[pos].used) pos = (pos + 1) & (cap - 1);
        slots[pos] = old;
    }
    free(set->slots); set->slots = slots; set->capacity = cap;
    return 1;
}

static int ipset_add(IpSet *set, uint64_t interval, unsigned char family,
                     const unsigned char address[16]) {
    if (!set->capacity || (set->count + 1) * 10 >= set->capacity * 7)
        if (!ipset_grow(set)) return 0;
    size_t pos = (size_t)hash_ip(interval, family, address) & (set->capacity - 1);
    while (set->slots[pos].used) {
        IpSlot *s = &set->slots[pos];
        if (s->interval == interval && s->family == family &&
            memcmp(s->address, address, family == 4 ? 4u : 16u) == 0) return 1;
        pos = (pos + 1) & (set->capacity - 1);
    }
    IpSlot *s = &set->slots[pos];
    s->used = 1; s->interval = interval; s->family = family;
    memcpy(s->address, address, family == 4 ? 4u : 16u);
    set->count++;
    return 2;
}

/* Учёт пакета в таблице энтропии текущего интервала. */
static void ent_add(EntMap *m, unsigned char family, const unsigned char address[16]) {
    if (m->overflow) return;
    if (m->uniq * 10 >= (uint64_t)ENT_SLOTS * 7) { m->overflow = 1; return; }
    size_t pos = (size_t)hash_addr(family, address) & (ENT_SLOTS - 1);
    for (;;) {
        EntSlot *s = &m->slots[pos];
        if (!s->used) {
            s->used = 1; s->family = family; s->count = 1;
            memcpy(s->address, address, family == 4 ? 4u : 16u);
            m->uniq++;
            return;
        }
        if (s->family == family &&
            memcmp(s->address, address, family == 4 ? 4u : 16u) == 0) { s->count++; return; }
        pos = (pos + 1) & (ENT_SLOTS - 1);
    }
}

static void ent_finalize(TrafficDataset *d, EntMap *m) {
    if (!m->started || m->cur >= d->count) return;
    TrafficRecord *r = &d->records[m->cur];
    double H;
    if (m->overflow || m->uniq == 0) {
        /* ln(числа уникальных источников) — верхняя граница энтропии */
        H = m->uniq > 1 ? log((double)m->uniq) : 0.0;
    } else {
        uint64_t total = 0;
        for (size_t i = 0; i < ENT_SLOTS; ++i) total += m->slots[i].count;
        H = 0.0;
        if (total) {
            for (size_t i = 0; i < ENT_SLOTS; ++i) {
                if (!m->slots[i].used) continue;
                double p = (double)m->slots[i].count / (double)total;
                H -= p * log(p);
            }
        }
    }
    r->src_entropy = H;
}

static void ent_reset(EntMap *m) {
    memset(m->slots, 0, ENT_SLOTS * sizeof(*m->slots));
    m->overflow = 0; m->uniq = 0;
}

static int ensure_records(TrafficDataset *d, uint64_t index) {
    if (index >= MAX_RECORDS) return 0;
    while (d->count <= (size_t)index) {
        TrafficRecord r = {0};
        r.interval = (uint64_t)d->count + 1;
        if (!dataset_add(d, &r)) return 0;
    }
    return 1;
}

static void parse_packet(const struct pcap_pkthdr *h, const unsigned char *p,
                         TrafficRecord *r, IpSet *ips, EntMap *ent,
                         int *allocation_error) {
    if (h->caplen < 14) return;
    size_t off = 14;
    uint16_t type = read_be16(p + 12);
    while (type == ETHERTYPE_VLAN || type == ETHERTYPE_QINQ) {
        if (h->caplen < off + 4) return;
        type = read_be16(p + off + 2); off += 4;
    }

    r->packets++;
    r->bytes += h->len;
    unsigned char src[16] = {0};
    unsigned char family = 0;
    uint8_t proto = 0;
    size_t l4off = 0;
    int first_fragment = 1;

    if (type == ETHERTYPE_IPV4) {
        if (h->caplen < off + 20 || (p[off] >> 4) != 4) return;
        size_t ihl = (size_t)(p[off] & 0x0f) * 4;
        if (ihl < 20 || h->caplen < off + ihl) return;
        proto = p[off + 9]; memcpy(src, p + off + 12, 4); family = 4;
        uint16_t frag = read_be16(p + off + 6);
        first_fragment = (frag & 0x1fff) == 0;
        l4off = off + ihl;
    } else if (type == ETHERTYPE_IPV6) {
        if (h->caplen < off + 40 || (p[off] >> 4) != 6) return;
        proto = p[off + 6]; memcpy(src, p + off + 8, 16); family = 6;
        l4off = off + 40;
        /* Базовый заголовок IPv6; extension headers здесь намеренно не разбираются. */
    } else {
        return;
    }

    ent_add(ent, family, src);

    int added = ipset_add(ips, r->interval, family, src);
    if (!added) *allocation_error = 1;
    else if (added == 2) r->unique_ips++;

    if (proto == IPPROTO_TCP) {
        r->tcp++;
        /* Считаем только начальный SYN (SYN=1, ACK=0). SYN-ACK — ответ сервера,
           а не попытка открыть соединение; иначе SYN завышается примерно вдвое.
           SYN-ACK считаем отдельно: в реальном SYN flood сервер отвечает на каждый
           SYN, поэтому без вычитания SYN-ACK доля SYN в TCP не превышает ~50 %. */
        if (first_fragment && h->caplen >= l4off + 14) {
            uint8_t flags = p[l4off + 13] & 0x12;
            if (flags == 0x02) r->syn++;
            else if (flags == 0x12) r->synack++;
        }
    } else if (proto == IPPROTO_UDP) {
        r->udp++;
    } else if (proto == IPPROTO_ICMP || proto == IPPROTO_ICMPV6) {
        r->icmp++;
    }
}

int pcap_load(const char *path, unsigned int interval_seconds,
              TrafficDataset *dataset, char *error, size_t error_size) {
    if (!path || !dataset || !error || error_size == 0 || interval_seconds == 0) return 0;
    error[0] = '\0';
    char pcap_error[PCAP_ERRBUF_SIZE] = {0};
    pcap_t *handle = pcap_open_offline(path, pcap_error);
    if (!handle) {
        snprintf(error, error_size, "Не удалось открыть PCAP: %s", pcap_error);
        return 0;
    }
    if (pcap_datalink(handle) != DLT_EN10MB) {
        snprintf(error, error_size, "Неподдерживаемый тип канального уровня (нужен Ethernet)");
        pcap_close(handle); return 0;
    }

    TrafficDataset temp; dataset_init(&temp);
    IpSet ips = {0};
    EntMap ent = {0};
    ent.slots = calloc(ENT_SLOTS, sizeof(*ent.slots));
    if (!ent.slots) {
        snprintf(error, error_size, "Недостаточно памяти");
        pcap_close(handle); return 0;
    }
    struct pcap_pkthdr *header = NULL;
    const unsigned char *packet = NULL;
    int status, failed = 0, have_first = 0;
    int64_t first_us = 0;
    while ((status = pcap_next_ex(handle, &header, &packet)) >= 0) {
        if (status == 0) continue;
        int64_t timestamp_us = (int64_t)header->ts.tv_sec * INT64_C(1000000) +
                               (int64_t)header->ts.tv_usec;
        if (!have_first) { first_us = timestamp_us; have_first = 1; }
        if (timestamp_us < first_us) timestamp_us = first_us;
        uint64_t index = (uint64_t)(timestamp_us - first_us) /
                         ((uint64_t)interval_seconds * UINT64_C(1000000));
        if (!ensure_records(&temp, index)) {
            snprintf(error, error_size, "Превышен лимит %d временных интервалов или недостаточно памяти", MAX_RECORDS);
            failed = 1; break;
        }
        if (!ent.started || index != ent.cur) {   /* смена интервала: считаем энтропию */
            ent_finalize(&temp, &ent);
            ent_reset(&ent);
            ent.cur = index; ent.started = 1;
        }
        parse_packet(header, packet, &temp.records[index], &ips, &ent, &failed);
        if (failed) { snprintf(error, error_size, "Недостаточно памяти при учёте уникальных IP-адресов"); break; }
    }
    if (!failed && status == -1) {
        snprintf(error, error_size, "Ошибка чтения PCAP: %s", pcap_geterr(handle));
        failed = 1;
    }
    if (!failed) ent_finalize(&temp, &ent);
    if (!failed && temp.count == 0) {
        snprintf(error, error_size, "В PCAP нет пакетов"); failed = 1;
    }
    pcap_close(handle); free(ips.slots); free(ent.slots);
    if (failed) { dataset_free(&temp); return 0; }
    dataset_free(dataset); *dataset = temp;
    return 1;
}