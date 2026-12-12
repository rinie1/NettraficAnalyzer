#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include <cairo.h>
#include "eval.h"
#include "analysis.h"
#include "anomaly.h"
#include "detection.h"
#include "statistics.h"
#include "tuning.h"

/* ------------------------------------------------------------------ */
/* Эталонные метки                                                    */
/* ------------------------------------------------------------------ */

int eval_load_labels(const char *path, TrafficDataset *d, char *err, size_t esz) {
    if (!path || !d || !err || !esz) return 0;
    err[0] = '\0';
    FILE *fp = fopen(path, "r");
    if (!fp) { snprintf(err, esz, "Не удалось открыть файл меток '%s'", path); return 0; }
    char line[256];
    size_t lineno = 0, set = 0;
    while (fgets(line, sizeof line, fp)) {
        lineno++;
        char *s = line;
        while (*s == ' ' || *s == '\t') s++;
        if (*s == '#' || *s == '\r' || *s == '\n' || *s == '\0') continue;
        unsigned long long iv;
        long type;
        char extra;
        if (sscanf(s, " %llu , %ld %c", &iv, &type, &extra) != 2 &&
            sscanf(s, " %llu %ld %c", &iv, &type, &extra) != 2) {
            continue; /* заголовок */
        }
        if (type < 0 || type > 3) {
            snprintf(err, esz, "Метка вне диапазона 0..3 в строке %zu", lineno);
            fclose(fp); return 0;
        }
        for (size_t i = 0; i < d->count; i++)
            if (d->records[i].interval == iv) { d->records[i].attack_type = (AttackType)type; set++; break; }
    }
    fclose(fp);
    if (!set) { snprintf(err, esz, "Ни одна метка не совпала с интервалами набора"); return 0; }
    return 1;
}

/* ------------------------------------------------------------------ */
/* Реализации методов на метрике «пакеты/интервал» (ln-шкала)         */
/* ------------------------------------------------------------------ */

typedef struct {
    double mu, sigma, med, mad, q1, q3;
    size_t n;
} BaseStats;

static int compare_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median_sorted(const double *v, size_t n) {
    if (!n) return 0.0;
    return (n % 2) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2.0;
}

static int base_stats(const TrafficDataset *d, BaselineRange b, int metric, BaseStats *s) {
    size_t bb, be;
    if (!baseline_resolve(d, b, &bb, &be)) return 0;
    double *v = malloc((be - bb) * sizeof(*v));
    if (!v) return 0;
    size_t n = 0;
    for (size_t i = bb; i < be; ++i) {
        if (d->records[i].packets == 0) continue;
        v[n++] = log1p(record_metric(&d->records[i], metric));
    }
    if (n < MIN_BASELINE_INTERVALS) { free(v); return 0; }
    qsort(v, n, sizeof(*v), compare_double);
    double sum = 0.0;
    for (size_t i = 0; i < n; ++i) sum += v[i];
    s->mu = sum / (double)n;
    double sq = 0.0;
    for (size_t i = 0; i < n; ++i) { double t = v[i] - s->mu; sq += t * t; }
    s->sigma = sqrt(sq / (double)n);
    if (s->sigma < LOG_SIGMA_FLOOR) s->sigma = LOG_SIGMA_FLOOR;
    s->med = median_sorted(v, n);
    double *dev = malloc(n * sizeof(*dev));
    if (!dev) { free(v); return 0; }
    for (size_t i = 0; i < n; ++i) dev[i] = fabs(v[i] - s->med);
    qsort(dev, n, sizeof(*dev), compare_double);
    s->mad = median_sorted(dev, n);
    double mad_floor = MAD_LIMIT_FACTOR * LOG_SIGMA_FLOOR;
    if (s->mad < mad_floor) s->mad = mad_floor;
    s->q1 = median_sorted(v, n / 2);
    s->q3 = median_sorted(v + (n + 1) / 2, n - (n + 1) / 2);
    if (s->q3 - s->q1 < NORMAL_IQR_TO_SIGMA * LOG_SIGMA_FLOOR)
        s->q1 = s->q3 - NORMAL_IQR_TO_SIGMA * LOG_SIGMA_FLOOR; /* держим IQR снизу */
    s->n = n;
    free(v); free(dev);
    return 1;
}

/* Флаги метода при параметре k. Предикаты — на ln-шкале. */
static void flags_zscore(const TrafficDataset *d, const BaseStats *s, double k, unsigned char *f) {
    for (size_t i = 0; i < d->count; ++i) {
        f[i] = (d->records[i].packets > 0 && d->records[i].packets >= FLOOR_PACKETS &&
                log1p((double)d->records[i].packets) > s->mu + k * s->sigma) ? 1 : 0;
    }
}
static void flags_mad(const TrafficDataset *d, const BaseStats *s, double k, unsigned char *f) {
    for (size_t i = 0; i < d->count; ++i) {
        f[i] = (d->records[i].packets > 0 && d->records[i].packets >= FLOOR_PACKETS &&
                MAD_LIMIT_FACTOR * (log1p((double)d->records[i].packets) - s->med) / s->mad > k) ? 1 : 0;
    }
}
static void flags_iqr(const TrafficDataset *d, const BaseStats *s, double k, unsigned char *f) {
    for (size_t i = 0; i < d->count; ++i) {
        f[i] = (d->records[i].packets > 0 && d->records[i].packets >= FLOOR_PACKETS &&
                log1p((double)d->records[i].packets) > s->q3 + k * (s->q3 - s->q1)) ? 1 : 0;
    }
}
static void flags_cusum(const TrafficDataset *d, const BaseStats *s, double k, unsigned char *f) {
    double K = CUSUM_K * s->sigma, H = k * s->sigma, S = 0.0;
    for (size_t i = 0; i < d->count; ++i) {
        f[i] = 0;
        if (d->records[i].packets == 0) { S = 0.0; continue; }
        S += (log1p((double)d->records[i].packets) - s->mu) - K;
        if (S < 0.0) S = 0.0;
        if (S > H && d->records[i].packets >= FLOOR_PACKETS) f[i] = 1;
    }
}

/* ------------------------------------------------------------------ */
/* Метрики качества                                                   */
/* ------------------------------------------------------------------ */

typedef struct {
    size_t tp, fp, fn, tn;
    double tpr, fpr, prec, f1;
} Quality;

static Quality quality(const unsigned char *flags, const TrafficDataset *d) {
    Quality q = {0, 0, 0, 0, 0, 0, 0, 0};
    for (size_t i = 0; i < d->count; ++i) {
        int truth = d->records[i].attack_type != ATTACK_NONE;
        if (flags[i] && truth) q.tp++;
        else if (flags[i] && !truth) q.fp++;
        else if (!flags[i] && truth) q.fn++;
        else q.tn++;
    }
    q.tpr = q.tp + q.fn ? (double)q.tp / (double)(q.tp + q.fn) : 0.0;
    q.fpr = q.fp + q.tn ? (double)q.fp / (double)(q.fp + q.tn) : 0.0;
    q.prec = q.tp + q.fp ? (double)q.tp / (double)(q.tp + q.fp) : 0.0;
    q.f1 = q.tp + 0.5 * (q.fp + q.fn) ? (double)q.tp / (double)(q.tp + 0.5 * (q.fp + q.fn)) : 0.0;
    return q;
}

/* Трапециевидная площадь под ROC с якорями (0,0) и (1,1). */
static double roc_auc(const double *fpr, const double *tpr, int npts) {
    double auc = 0.0;
    for (int i = 0; i <= npts; ++i) {
        double x0 = i == 0 ? 0.0 : fpr[i - 1];
        double y0 = i == 0 ? 0.0 : tpr[i - 1];
        double x1 = i == npts ? 1.0 : fpr[i];
        double y1 = i == npts ? 1.0 : tpr[i];
        auc += (x1 - x0) * (y0 + y1) / 2.0;
    }
    return auc;
}

/* ------------------------------------------------------------------ */
/* Сравнение методов                                                  */
/* ------------------------------------------------------------------ */

typedef enum { M_Z = 0, M_MAD, M_IQR, M_CUSUM, M_EWMA, M_FIXED_Z, M_COUNT } MethodId;

static const char *method_title(MethodId m) {
    switch (m) {
        case M_Z: return "Пороговый (μ + k·σ)";
        case M_MAD: return "MAD (robust Z)";
        case M_IQR: return "IQR (Tukey, k·IQR)";
        case M_CUSUM: return "CUSUM (K=0.5σ, H=k·σ)";
        case M_EWMA: return "EWMA (α=0.3, μ+k·σe)";
        case M_FIXED_Z: return "Z-score (фикс. k=3)";
        default: return "?";
    }
}

/* EWMA нельзя с k ≤ 1: множитель должен быть > 1. */
static int method_valid_k(MethodId m, double k) {
    return !(m == M_EWMA && k <= 1.0);
}

int eval_run(const TrafficDataset *d, FILE *out, const char *csv_path, const char *roc_path) {
    if (!d || !d->records || !d->count || !out) return 0;
    size_t n = d->count, nattack = 0;
    for (size_t i = 0; i < n; ++i) if (d->records[i].attack_type != ATTACK_NONE) nattack++;
    if (!nattack) { fprintf(out, "В наборе нет интервалов с эталонной меткой атаки.\n"); return 0; }

    BaselineRange b = {0, 0};
    BaselineRange autob; double gap = 0.0;
    const char *bnote = "весь набор";
    if (baseline_auto(d, &autob, &gap) && gap >= AUTO_BASE_MIN_GAP) { b = autob; bnote = "автоподбор"; }

    BaseStats st;
    if (!base_stats(d, b, 0, &st)) { fprintf(out, "Не удалось построить базу.\n"); return 0; }

    const int nk = (int)((EVAL_K_MAX - EVAL_K_MIN) / EVAL_K_STEP + 1.5);
    double *kf = calloc((size_t)nk, sizeof(*kf));
    unsigned char *flags = calloc(n, 1);
    unsigned char *ewma_skip = calloc((size_t)nk, 1);
    if (!kf || !flags) { free(kf); free(flags); free(ewma_skip); return 0; }
    for (int i = 0; i < nk; ++i) kf[i] = EVAL_K_MIN + (double)i * EVAL_K_STEP;

    double fpr[M_COUNT][64], tpr[M_COUNT][64];
    Quality best[M_COUNT];
    double bestk[M_COUNT];
    int npts[M_COUNT] = {0};
    for (int m = 0; m < M_COUNT; ++m) { best[m].f1 = -1.0; bestk[m] = 0.0; }

    FILE *csv = csv_path ? fopen(csv_path, "w") : NULL;
    if (csv) fprintf(csv, "method,k,TP,FP,FN,TN,TPR,FPR,precision,F1\n");

    for (int m = 0; m < M_COUNT; ++m) {
        int p = 0;
        if (m == M_FIXED_Z) {
            flags_zscore(d, &st, ZSCORE_LIMIT, flags);
            Quality q = quality(flags, d);
            best[m] = q; bestk[m] = ZSCORE_LIMIT;
            fpr[m][p] = q.fpr; tpr[m][p] = q.tpr; p++;
        } else if (m == M_EWMA) {
            for (int i = 0; i < nk; ++i) {
                if (!method_valid_k((MethodId)m, kf[i])) continue;
                memset(flags, 0, n);
                if (!ewma_detect(d, 0.3, kf[i], b, flags, NULL, NULL, NULL)) { ewma_skip[i] = 1; continue; }
                Quality q = quality(flags, d);
                if (q.f1 > best[m].f1) { best[m] = q; bestk[m] = kf[i]; }
                fpr[m][p] = q.fpr; tpr[m][p] = q.tpr; p++;
                if (csv) fprintf(csv, "\"%s\",%.2f,%zu,%zu,%zu,%zu,%.4f,%.4f,%.4f,%.4f\n",
                                 method_title((MethodId)m), kf[i], q.tp, q.fp, q.fn, q.tn, q.tpr, q.fpr, q.prec, q.f1);
            }
        } else {
            for (int i = 0; i < nk; ++i) {
                switch (m) {
                    case M_Z: flags_zscore(d, &st, kf[i], flags); break;
                    case M_MAD: flags_mad(d, &st, kf[i], flags); break;
                    case M_IQR: flags_iqr(d, &st, kf[i], flags); break;
                    case M_CUSUM: flags_cusum(d, &st, kf[i], flags); break;
                    default: break;
                }
                Quality q = quality(flags, d);
                if (q.f1 > best[m].f1) { best[m] = q; bestk[m] = kf[i]; }
                fpr[m][p] = q.fpr; tpr[m][p] = q.tpr; p++;
                if (csv) fprintf(csv, "\"%s\",%.2f,%zu,%zu,%zu,%zu,%.4f,%.4f,%.4f,%.4f\n",
                                 method_title((MethodId)m), kf[i], q.tp, q.fp, q.fn, q.tn, q.tpr, q.fpr, q.prec, q.f1);
            }
        }
        /* сортировка точек по FPR для корректной трапеции */
        for (int i = 0; i < p; ++i)
            for (int j = i + 1; j < p; ++j)
                /* при равном FPR — по возрастанию TPR, иначе кривая «проваливается» к нулю */
                if (fpr[m][j] < fpr[m][i] ||
                    (fpr[m][j] == fpr[m][i] && tpr[m][j] < tpr[m][i])) {
                    double t = fpr[m][i]; fpr[m][i] = fpr[m][j]; fpr[m][j] = t;
                    t = tpr[m][i]; tpr[m][i] = tpr[m][j]; tpr[m][j] = t;
                }
        npts[m] = p;
    }
    if (csv) fclose(csv);

    fprintf(out, "ОЦЕНКА КАЧЕСТВА ОБНАРУЖЕНИЯ (метрика: пакеты/интервал, ln-шкала)\n");
    fprintf(out, "Интервалов: %zu, из них атака: %zu; база: %s\n\n", n, nattack, bnote);
    fprintf(out, "%-28s %6s %7s %7s %7s %7s %8s\n", "Метод", "k*", "TPR", "FPR", "Prec", "F1", "ROC-AUC");
    for (int m = 0; m < M_COUNT; ++m) {
        /* у метода с фиксированным k одна точка, а не кривая: AUC не определена */
        fprintf(out, "%-28s %6.2f %7.3f %7.3f %7.3f %7.3f ",
                method_title((MethodId)m), bestk[m], best[m].tpr, best[m].fpr,
                best[m].prec, best[m].f1);
        if (npts[m] < 2) fprintf(out, "%8s\n", "—");
        else fprintf(out, "%8.4f\n", roc_auc(fpr[m], tpr[m], npts[m]));
    }
    fprintf(out, "\nk* — параметр с максимальным F1. ROC-AUC — площадь под кривой\n"
                 "(свип k от %.2f до %.2f, шаг %.2f; у Z-score k фиксирован — одна точка, AUC «—»).\n",
            EVAL_K_MIN, EVAL_K_MAX, EVAL_K_STEP);

    /* --- Качество классификации типа атаки (IQR + эвристики серий) --- */
    Label *labels = calloc(n, sizeof(Label));
    AnomalyLimits lim;
    if (labels && classify_intervals(d, b, labels, &lim)) {
        fprintf(out, "\nКАЧЕСТВО КЛАССИФИКАЦИИ ТИПА АТАКИ (пороги IQR + эвристики серий)\n\n");
        fprintf(out, "%-14s %9s %7s %7s\n", "Класс", "Support", "Prec", "Recall");
        static const struct { AttackType at; Label lbl; const char *name; } cls[] = {
            {ATTACK_UDP_FLOOD, LBL_UDP, "UDP Flood"},
            {ATTACK_ICMP_FLOOD, LBL_ICMP, "ICMP Flood"},
            {ATTACK_SYN_FLOOD, LBL_SYN, "SYN Flood"},
        };
        size_t tp_all = 0, fp_all = 0, fn_all = 0;
        for (int c = 0; c < 3; ++c) {
            size_t tp = 0, sup = 0, pred = 0;
            for (size_t i = 0; i < n; ++i) {
                int truth = d->records[i].attack_type == cls[c].at;
                int predp = labels[i] == cls[c].lbl || labels[i] == LBL_MIXED;
                if (truth) sup++;
                if (predp) pred++;
                if (truth && predp) tp++;
            }
            double prec = pred ? (double)tp / pred : 0.0;
            double rec = sup ? (double)tp / sup : 0.0;
            fprintf(out, "%-14s %9zu %7.3f %7.3f\n", cls[c].name, sup, prec, rec);
        }
        for (size_t i = 0; i < n; ++i) {
            int truth = d->records[i].attack_type != ATTACK_NONE;
            int predp = label_is_flood(labels[i]);
            if (predp && truth) tp_all++;
            else if (predp && !truth) fp_all++;
            else if (!predp && truth) fn_all++;
        }
        double f1d = tp_all + 0.5 * (fp_all + fn_all) ?
                     (double)tp_all / (double)(tp_all + 0.5 * (fp_all + fn_all)) : 0.0;
        fprintf(out, "\nОбнаружение атаки любого типа: TP=%zu FP=%zu FN=%zu, F1=%.3f\n",
                tp_all, fp_all, fn_all, f1d);
    }
    free(labels); free(kf); free(flags); free(ewma_skip);

    /* --- ROC PNG --- */
    if (roc_path) {
        int W = 640, H = 640, mrg = 70;
        cairo_surface_t *sf = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, W, H);
        cairo_t *cr = cairo_create(sf);
        cairo_set_source_rgb(cr, 1, 1, 1); cairo_paint(cr);
        double x0 = mrg, y0 = mrg, w = W - 2 * mrg, h = H - 2 * mrg;
        /* сетка и оси */
        cairo_set_source_rgb(cr, 0.85, 0.85, 0.85); cairo_set_line_width(cr, 1);
        for (int i = 0; i <= 10; ++i) {
            double fx = x0 + w * i / 10.0, fy = y0 + h * i / 10.0;
            cairo_move_to(cr, fx, y0); cairo_line_to(cr, fx, y0 + h);
            cairo_move_to(cr, x0, fy); cairo_line_to(cr, x0 + w, fy);
        }
        cairo_stroke(cr);
        cairo_set_source_rgb(cr, 0, 0, 0); cairo_set_line_width(cr, 1.5);
        cairo_rectangle(cr, x0, y0, w, h); cairo_stroke(cr);
        /* диагональ случайного классификатора */
        cairo_set_source_rgb(cr, 0.5, 0.5, 0.5); cairo_set_dash(cr, (double[]){4, 4}, 2, 0);
        cairo_move_to(cr, x0, y0 + h); cairo_line_to(cr, x0 + w, y0); cairo_stroke(cr);
        cairo_set_dash(cr, NULL, 0, 0);
        /* подписи осей */
        cairo_set_font_size(cr, 14);
        cairo_move_to(cr, x0 + w / 2 - 70, H - 20); cairo_show_text(cr, "FPR (ложные тревоги)");
        cairo_save(cr); cairo_translate(cr, 20, y0 + h / 2 + 60); cairo_rotate(cr, -M_PI / 2);
        cairo_show_text(cr, "TPR (полнота)"); cairo_restore(cr);
        /* кривые методов */
        static const double col[M_COUNT][3] = {
            {0.90, 0.10, 0.10}, {0.10, 0.50, 0.90}, {0.10, 0.70, 0.25},
            {0.90, 0.55, 0.05}, {0.55, 0.20, 0.80}, {0.40, 0.40, 0.40}
        };
        double ly = y0 + 25;
        for (int m = 0; m < M_COUNT; ++m) {
            if (!npts[m]) continue;
            cairo_set_source_rgb(cr, col[m][0], col[m][1], col[m][2]);
            cairo_set_line_width(cr, 2);
            if (npts[m] < 2) { /* одна рабочая точка — маркер, а не кривая */
                cairo_arc(cr, x0 + w * fpr[m][0], y0 + h * (1.0 - tpr[m][0]), 5, 0, 2 * M_PI);
                cairo_fill(cr);
                char one[128];
                snprintf(one, sizeof one, "%s  (одна точка)", method_title((MethodId)m));
                cairo_set_font_size(cr, 12);
                cairo_move_to(cr, x0 + 10, ly); cairo_show_text(cr, one); ly += 18;
                continue;
            }
            cairo_move_to(cr, x0, y0 + h - h * (0 + 0) );
            double px = x0, py = y0 + h;
            for (int i = 0; i <= npts[m]; ++i) {
                double fx = i == 0 ? 0.0 : fpr[m][i - 1];
                double fy = i == 0 ? 0.0 : tpr[m][i - 1];
                double nx = x0 + w * fx, ny = y0 + h * (1.0 - fy);
                cairo_line_to(cr, nx, ny); px = nx; py = ny;
            }
            cairo_line_to(cr, x0 + w, y0); cairo_stroke(cr);
            (void)px; (void)py;
            char leg[128];
            snprintf(leg, sizeof leg, "%s  AUC=%.3f", method_title((MethodId)m), roc_auc(fpr[m], tpr[m], npts[m]));
            cairo_set_font_size(cr, 12);
            cairo_move_to(cr, x0 + 10, ly);
            cairo_show_text(cr, leg); ly += 18;
        }
        cairo_destroy(cr);
        cairo_surface_write_to_png(sf, roc_path);
        cairo_surface_destroy(sf);
    }
    return 1;
}