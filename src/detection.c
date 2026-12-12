#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "detection.h"
#include "anomaly.h"
#include "statistics.h"
#include "tuning.h"

/* ------------------------------------------------------------------ */
/* Классификация                                                       */
/* ------------------------------------------------------------------ */

enum { BIT_UDP = 1, BIT_ICMP = 2, BIT_SYN = 4, BIT_VOLUME = 8 };

static double ratio(uint64_t a, uint64_t b) { return b ? (double)a / (double)b : 0.0; }

/* Серия: интервалы с признаком bit, допускающая FLOOD_RUN_MAX_GAP пустых
   подряд. run_len[i] = число интервалов с признаком в серии, где лежит i. */
static void compute_runs(const unsigned char *sig, size_t n, unsigned bit, size_t *run_len) {
    size_t i = 0;
    while (i < n) {
        if (!(sig[i] & bit)) { run_len[i++] = 0; continue; }
        size_t start = i, last = i, count = 1, j = i + 1;
        while (j < n) {
            if (sig[j] & bit) { last = j; count++; j++; continue; }
            size_t gap = 0;
            while (j + gap < n && !(sig[j + gap] & bit)) gap++;
            if (j + gap < n && gap <= FLOOD_RUN_MAX_GAP) j += gap; else break;
        }
        for (size_t k = start; k <= last; k++) run_len[k] = (sig[k] & bit) ? count : 0;
        i = last + 1;
    }
}

const char *label_name(Label l) {
    switch (l) {
        case LBL_UDP: return "UDP Flood";
        case LBL_ICMP: return "ICMP Flood";
        case LBL_SYN: return "SYN Flood";
        case LBL_MIXED: return "Смешанная атака";
        case LBL_SHORT: return "Короткий всплеск";
        case LBL_BULK: return "Крупная передача данных";
        case LBL_OTHER: return "Всплеск (тип не определён)";
        default: return "Норма";
    }
}

const char *label_note(Label l) {
    switch (l) {
        case LBL_UDP: return "Выброс UDP, UDP ≥ 50 % пакетов, серия ≥ 3 интервалов";
        case LBL_ICMP: return "Выброс ICMP, ICMP ≥ 50 % пакетов, серия ≥ 3 интервалов";
        case LBL_SYN: return "Выброс SYN, SYN ≥ 70 % TCP без SYN-ACK или ≥ 25 % пакетов, серия ≥ 3 интервалов";
        case LBL_MIXED: return "Одновременно признаки нескольких видов flood";
        case LBL_SHORT: return "Признак есть, но серия короче 3 интервалов — не flood";
        case LBL_BULK: return "TCP, крупные пакеты, мало источников — похоже на скачивание";
        case LBL_OTHER: return "Объём выше нормы, но состав не похож на UDP/ICMP/SYN flood (например, slow-атаки)";
        default: return "";
    }
}

int label_is_flood(Label l) { return l == LBL_UDP || l == LBL_ICMP || l == LBL_SYN || l == LBL_MIXED; }

int classify_intervals(const TrafficDataset *d, BaselineRange baseline, Label *labels, AnomalyLimits *lim_out) {
    if (!d || !d->records || !d->count || !labels) return 0;
    size_t n = d->count;
    unsigned char *flags = calloc(n * ANOMALY_SIGNALS, 1);
    unsigned char *sig = calloc(n, 1);
    size_t *run = calloc(3 * n, sizeof(*run));
    if (!flags || !sig || !run) { free(flags); free(sig); free(run); return 0; }

    AnomalyLimits lim;
    /* Границы по квартилям (IQR): устойчивы к тому, что сама атака входит в набор. */
    if (!anomaly_detect(d, baseline, ANOMALY_IQR, 0.0, flags, &lim)) {
        free(flags); free(sig); free(run); return 0;
    }
    for (size_t i = 0; i < n; i++) {
        const TrafficRecord *r = &d->records[i];
        const unsigned char *f = &flags[i * ANOMALY_SIGNALS];
        if (f[SIGNAL_UDP] && ratio(r->udp, r->packets) >= SHARE_UDP) sig[i] |= BIT_UDP;
        if (f[SIGNAL_ICMP] && ratio(r->icmp, r->packets) >= SHARE_ICMP) sig[i] |= BIT_ICMP;
        /* Доля SYN считается от TCP-пакетов БЕЗ SYN-ACK: в реальном SYN flood
           сервер отвечает SYN-ACK (часто с ретрансмиссиями) на каждый SYN, иначе
           порог 70 % от всех TCP недостижим (SYN ≤ ~50 %) и атака уходит в
           «тип не определён». Запасной критерий — SYN ≥ 25 % всех пакетов:
           легитимный трафик обычно даёт < 10 % SYN, а классический flood у
           жертвы — треть и больше (SYN + SYN-ACK + ретрансмиссии). */
        uint64_t tcp_no_ack = r->tcp > r->synack ? r->tcp - r->synack : 0;
        if (f[SIGNAL_SYN] &&
            (ratio(r->syn, tcp_no_ack) >= SHARE_SYN_OF_TCP ||
             ratio(r->syn, r->packets) >= SHARE_SYN_OF_PACKETS)) sig[i] |= BIT_SYN;
        if (f[SIGNAL_PACKETS]) sig[i] |= BIT_VOLUME;
    }
    compute_runs(sig, n, BIT_UDP, run);
    compute_runs(sig, n, BIT_ICMP, run + n);
    compute_runs(sig, n, BIT_SYN, run + 2 * n);
    size_t min_run = n >= SHORT_DATASET ? MIN_FLOOD_RUN : 1;

    for (size_t i = 0; i < n; i++) {
        const TrafficRecord *r = &d->records[i];
        int fu = (sig[i] & BIT_UDP) && run[i] >= min_run;
        int fi = (sig[i] & BIT_ICMP) && run[n + i] >= min_run;
        int fs = (sig[i] & BIT_SYN) && run[2 * n + i] >= min_run;
        Label l = LBL_NORMAL;
        if (fu + fi + fs > 1) l = LBL_MIXED;
        else if (fu) l = LBL_UDP;
        else if (fi) l = LBL_ICMP;
        else if (fs) l = LBL_SYN;
        else if (sig[i] & (BIT_UDP | BIT_ICMP | BIT_SYN)) l = LBL_SHORT;
        else if (sig[i] & BIT_VOLUME) {
            double avg = r->packets ? (double)r->bytes / (double)r->packets : 0.0;
            l = (ratio(r->tcp, r->packets) >= BULK_MIN_TCP_SHARE && avg >= BULK_MIN_AVG_PACKET &&
                 r->unique_ips <= BULK_MAX_SOURCES) ? LBL_BULK : LBL_OTHER;
        }
        labels[i] = l;
    }
    if (lim_out) *lim_out = lim;
    free(flags); free(sig); free(run);
    return 1;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median_of(double *v, size_t n) {
    qsort(v, n, sizeof(*v), cmp_double);
    return n % 2 ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2.0;
}

int ewma_detect(const TrafficDataset *d, double alpha, double multiplier,
                BaselineRange baseline, unsigned char *flags, double *baseline_out, double *limit_out,
                EwmaInfo *info) {
    if (!d || !d->records || !flags || !isfinite(alpha) || alpha <= 0.0 || alpha > 1.0 ||
        !isfinite(multiplier) || multiplier <= 1.0) return 0;

    size_t n = d->count, bb, be, active = 0;
    if (!baseline_resolve(d, baseline, &bb, &be)) return 0;
    for (size_t i = bb; i < be; i++) if (d->records[i].packets > 0) active++;
    if (active < MIN_BASELINE_INTERVALS) return 0;
    size_t total_active = count_active_intervals(d);

    /* Уровень: начальная оценка — медиана первых активных интервалов,
       дальше его ведёт EWMA. Пустые интервалы в EWMA не входят: «тишина» —
       не уровень нагрузки, и иначе база сползает к нулю, а любая активность
       становится «всплеском».
       Масштаб шума: робастная оценка (MAD) по ВСЕМУ ряду активных интервалов.
       Анализ офлайновый, так что это допустимо; MAD устойчив к тому, что сами
       всплески занимают меньшую часть ряда. Для трафика с «маячком» в
       несколько пакетов и редкими сессиями в сотни пакетов естественный
       разброс велик, и оценка по короткому началу записи его занижает. */
    size_t warm = active < EWMA_WARMUP_ACTIVE ? active : EWMA_WARMUP_ACTIVE;
    double *all = malloc(active * sizeof(*all));
    double *w = malloc(warm * sizeof(*w));
    if (!all || !w) { free(all); free(w); return 0; }
    size_t k = 0, m = 0;
    for (size_t i = bb; i < be; i++) {
        if (d->records[i].packets == 0) continue;
        double lx = log1p((double)d->records[i].packets);
        all[m++] = lx;
        if (k < warm) w[k++] = lx;
    }
    double mean = median_of(w, warm);
    double center = median_of(all, active);
    for (size_t i = 0; i < active; i++) all[i] = fabs(all[i] - center);
    double sigma_ref = 1.4826 * median_of(all, active);
    free(all); free(w);
    if (sigma_ref < LOG_SIGMA_FLOOR) sigma_ref = LOG_SIGMA_FLOOR;
    double variance = sigma_ref * sigma_ref;

    size_t flagged = 0, consecutive = 0, idle = 0, quiet = 0;
    int in_attack = 0;
    for (size_t i = 0; i < n; i++) {
        flags[i] = 0;
        if (baseline_out) baseline_out[i] = 0.0;
        if (limit_out) limit_out[i] = 0.0;
        if (d->records[i].packets == 0) { idle++; continue; }

        double sigma = sqrt(variance);
        if (sigma < sigma_ref) sigma = sigma_ref;
        double log_limit = mean + multiplier * sigma;
        double limit = expm1(log_limit);
        if (!isfinite(limit) || limit > 1.0e12) limit = 1.0e12;
        double raw = (double)d->records[i].packets;
        double x = log1p(raw);
        if (baseline_out) baseline_out[i] = expm1(mean);
        if (limit_out) limit_out[i] = limit;

        /* Гистерезис (триггер Шмитта): вход в атаку — выше верхнего порога
           mean + k·σ; пока атака идёт, всплеском считается и всё выше нижнего
           порога mean + (1+k)/2·σ. Иначе один интервал чуть ниже порога
           (было: 204 при пороге 216) обновлял бы базу и «растворял» атаку. */
        double low_limit = expm1(mean + 0.5 * (1.0 + multiplier) * sigma);
        int hit = raw >= FLOOR_PACKETS &&
                  (raw > limit || (in_attack && raw > low_limit));
        if (hit) {
            flags[i] = 1; flagged++; consecutive++; quiet = 0; in_attack = 1;
            /* Только при устойчивом сдвиге нагрузки (EWMA_ADAPT_AFTER подряд)
               база медленно дрейфует; значение усечено границей. */
            if (consecutive >= EWMA_ADAPT_AFTER) {
                double clipped = fmin(x, log_limit), delta = clipped - mean;
                mean += alpha * delta;
                variance = (1.0 - alpha) * (variance + alpha * delta * delta);
            }
        } else {
            if (in_attack) {
                /* Выход из атаки — только после EWMA_EXIT_QUIET спокойных подряд;
                   пока ждём, базу не трогаем. */
                consecutive++;
                if (++quiet >= EWMA_EXIT_QUIET) { in_attack = 0; consecutive = 0; quiet = 0; }
                else continue;
            } else consecutive = 0;
            double delta = x - mean;
            mean += alpha * delta;
            variance = (1.0 - alpha) * (variance + alpha * delta * delta);
        }
    }
    if (info) { info->active_total = total_active; info->baseline_active = active; info->idle_skipped = idle; info->baseline_n = warm; info->flagged = flagged; }
    return 1;
}

