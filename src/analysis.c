#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "analysis.h"
#include "tuning.h"

void analysis_params_default(AnalysisParams *p) {
    memset(p, 0, sizeof(*p));
    p->method = SPIKE_EWMA; p->threshold_factor = 2.0; p->alpha = 0.3; p->ewma_multiplier = 3.0;
    p->base_mode = BASE_AUTO;
}

const char *spike_method_name(SpikeMethod m) {
    switch (m) {
        case SPIKE_THRESHOLD: return "Пороговый (среднее + k·σ)";
        case SPIKE_ZSCORE: return "Z-score";
        case SPIKE_IQR: return "IQR (межквартильный размах)";
        case SPIKE_EWMA: return "EWMA (скользящее среднее)";
        case SPIKE_CUSUM: return "CUSUM (детектор разладки)";
        case SPIKE_MAD: return "MAD (модифицированный Z-score)";
        default: return "?";
    }
}

void analysis_free(Analysis *a) {
    if (!a) return;
    free(a->labels); free(a->spike); free(a->limit); free(a->base); free(a->segments);
    memset(a, 0, sizeof(*a));
}

static void fail(Analysis *a, const char *msg) { a->ok = 0; snprintf(a->error, sizeof(a->error), "%s", msg); }

static void build_segments(const TrafficDataset *d, Analysis *a) {
    size_t n = a->n, cap = 16;
    a->segments = malloc(cap * sizeof(Segment)); a->nseg = 0;
    if (!a->segments) return;
    size_t i = 0;
    while (i < n) {
        if (a->labels[i] == LBL_NORMAL) { i++; continue; }
        Label l = a->labels[i];
        size_t last = i;
        for (;;) { /* заглядываем вперёд не дальше чем на 3 записи */
            size_t m = last + 1, lim = last + 4 < n ? last + 4 : n;
            while (m < lim && a->labels[m] == LBL_NORMAL) m++;
            if (m < lim && a->labels[m] == l) last = m; else break;
        }
        Segment s = {i, last, l, 0, 0, 0.0, 0};
        size_t act = 0;
        for (size_t k = i; k <= last; k++) {
            if (a->labels[k] == l) s.intervals++;
            uint64_t p = d->records[k].packets;
            if (p) { act++; s.total += p; if (p > s.peak) s.peak = p; }
        }
        s.mean = act ? (double)s.total / (double)act : 0.0;
        if (!label_is_flood(l) && s.intervals < 2) { a->minor++; i = last + 1; continue; } /* одиночные «шумовые» всплески не выносим в таблицу */
        if (a->nseg == cap) {
            cap *= 2; Segment *t = realloc(a->segments, cap * sizeof(Segment));
            if (!t) return;
            a->segments = t;
        }
        a->segments[a->nseg++] = s;
        i = last + 1;
    }
}

static AnomalyMethod map_method(SpikeMethod m, double *factor) {
    switch (m) {
        case SPIKE_THRESHOLD: return ANOMALY_THRESHOLD;
        case SPIKE_ZSCORE: *factor = ZSCORE_LIMIT; return ANOMALY_ZSCORE;
        case SPIKE_IQR: *factor = IQR_FACTOR; return ANOMALY_IQR;
        case SPIKE_CUSUM: *factor = CUSUM_H; return ANOMALY_CUSUM;
        case SPIKE_MAD: return ANOMALY_MAD;
        default: return ANOMALY_IQR;
    }
}

int analysis_run(const TrafficDataset *d, const AnalysisParams *p, Analysis *a) {
    memset(a, 0, sizeof(*a));
    if (!d || !d->records || d->count == 0) { fail(a, "Нет данных"); return 0; }
    size_t n = d->count;
    a->n = n;
    a->labels = calloc(n, sizeof(Label)); a->spike = calloc(n, 1);
    a->limit = calloc(n, sizeof(double)); a->base = calloc(n, sizeof(double));
    if (!a->labels || !a->spike || !a->limit || !a->base) { analysis_free(a); fail(a, "Недостаточно памяти"); return 0; }

    BaselineRange b = {0, 0};
    BaselineRange autob; double gap = 0.0;
    int have_auto = baseline_auto(d, &autob, &gap);
    if (have_auto) a->masking_ratio = exp(gap);
    if (p->base_mode == BASE_MANUAL) {
        if (!baseline_from_intervals(d, p->manual_first, p->manual_last, &b)) {
            analysis_free(a); fail(a, "В выбранном диапазоне базы нет интервалов"); return 0;
        }
    } else if (p->base_mode == BASE_AUTO && have_auto && gap >= AUTO_BASE_MIN_GAP) {
        b = autob; a->baseline_auto = 1;
    }
    size_t bb, be;
    if (!baseline_resolve(d, b, &bb, &be)) { analysis_free(a); fail(a, "Пустая база"); return 0; }
    a->baseline = b;
    a->baseline_active = 0;
    for (size_t i = bb; i < be; i++) if (d->records[i].packets) a->baseline_active++;
    if (a->baseline_active < MIN_BASELINE_INTERVALS) {
        char m[200]; snprintf(m, sizeof m, "В базе %zu активных интервалов, нужно не менее %d. Расширьте диапазон базы.",
                              a->baseline_active, MIN_BASELINE_INTERVALS);
        analysis_free(a); fail(a, m); return 0;
    }

    /* Классификация (всегда по IQR). */
    AnomalyLimits lim;
    if (!classify_intervals(d, b, a->labels, &lim)) { analysis_free(a); fail(a, "Не удалось выполнить классификацию"); return 0; }

    /* Всплески выбранным методом. */
    if (p->method == SPIKE_EWMA) {
        EwmaInfo info;
        if (!ewma_detect(d, p->alpha, p->ewma_multiplier, b, a->spike, a->base, a->limit, &info)) {
            analysis_free(a); fail(a, "Неверные параметры EWMA (0 < α ≤ 1, множитель > 1)"); return 0;
        }
    } else {
        unsigned char *f = calloc(n * ANOMALY_SIGNALS, 1);
        AnomalyLimits l2;
        double factor = p->threshold_factor;
        AnomalyMethod am = map_method(p->method, &factor);
        if (!f || !anomaly_detect(d, b, am, factor, f, &l2)) {
            free(f); analysis_free(a); fail(a, "Неверные параметры метода"); return 0;
        }
        for (size_t i = 0; i < n; i++) {
            a->spike[i] = 0;
            for (int s = 0; s < ANOMALY_SIGNALS; s++)
                if (f[i * ANOMALY_SIGNALS + s]) { a->spike[i] = 1; break; }
            a->limit[i] = l2.limit[SIGNAL_PACKETS];
        }
        free(f);
    }
    for (size_t i = 0; i < n; i++) {
        if (a->spike[i]) a->spikes++;
        if (label_is_flood(a->labels[i])) a->floods++;
    }
    build_segments(d, a);
    a->ok = 1;
    return 1;
}