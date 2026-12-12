#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include "anomaly.h"
#include "statistics.h"
#include "tuning.h"

static const int metric_ids[ANOMALY_SIGNALS] = {0, 3, 4, 5, 6, 7};
static const double noise_floor[ANOMALY_SIGNALS] = {
    FLOOR_PACKETS, FLOOR_UDP, FLOOR_ICMP, FLOOR_SYN, FLOOR_SRCIPS, FLOOR_ENTROPY
};

static int compare_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double median_sorted(const double *v, size_t n) {
    if (n == 0) return 0.0;
    if (n % 2) return v[n / 2];
    return (v[n / 2 - 1] + v[n / 2]) / 2.0;
}

/* Среднее и σ активных интервалов базы на ln(1+x)-шкале (σ с нижней границей). */
static int baseline_stats(const TrafficDataset *d, size_t bbegin, size_t bend,
                          int metric, double *mu, double *sigma, size_t *n_out) {
    double *v = malloc((bend - bbegin) * sizeof(*v));
    if (!v) return 0;
    size_t n = 0;
    double sum = 0.0;
    for (size_t i = bbegin; i < bend; ++i) {
        if (d->records[i].packets == 0) continue;
        v[n] = log1p(record_metric(&d->records[i], metric));
        sum += v[n++];
    }
    free(v);
    if (n < MIN_BASELINE_INTERVALS) return 0;
    /* mean требует второго прохода - дешевле пересчитать, чем хранить. */
    double mean = 0.0;
    for (size_t i = bbegin; i < bend; ++i) {
        if (d->records[i].packets == 0) continue;
        mean += log1p(record_metric(&d->records[i], metric));
    }
    mean /= (double)n;
    double sq = 0.0;
    for (size_t i = bbegin; i < bend; ++i) {
        if (d->records[i].packets == 0) continue;
        double t = log1p(record_metric(&d->records[i], metric)) - mean;
        sq += t * t;
    }
    double s = sqrt(sq / (double)n);
    if (s < LOG_SIGMA_FLOOR) s = LOG_SIGMA_FLOOR;
    *mu = mean; *sigma = s; *n_out = n;
    return 1;
}

/* Граница одного сигнала: среднее+σ (пороговый, Z-score), квартили (IQR) или
   медиана+MAD (модифицированный Z-score) по активным интервалам базы на ln(1+x). */
static int compute_limit(const TrafficDataset *d, size_t bbegin, size_t bend,
                         int metric, AnomalyMethod method, double factor,
                         double *limit, size_t *baseline_n) {
    double mean, sigma;
    size_t n;
    if (!baseline_stats(d, bbegin, bend, metric, &mean, &sigma, &n)) return 0;

    double log_limit;
    if (method == ANOMALY_THRESHOLD) {
        if (!isfinite(factor) || factor <= 0.0) return 0;
        log_limit = mean + factor * sigma;
    } else if (method == ANOMALY_ZSCORE) {
        log_limit = mean + ZSCORE_LIMIT * sigma;
    } else if (method == ANOMALY_CUSUM) {
        /* Информативная граница: уровень, при котором CUSUM пересекает H. */
        if (!isfinite(factor) || factor <= 0.0) return 0;
        log_limit = mean + CUSUM_K * sigma + factor * sigma;
    } else if (method == ANOMALY_MAD) {
        if (!isfinite(factor) || factor <= 0.0) return 0;
        double *v = malloc((bend - bbegin) * sizeof(*v));
        if (!v) return 0;
        size_t m = 0;
        for (size_t i = bbegin; i < bend; ++i) {
            if (d->records[i].packets == 0) continue;
            v[m++] = log1p(record_metric(&d->records[i], metric));
        }
        qsort(v, m, sizeof(*v), compare_double);
        double med = median_sorted(v, m);
        for (size_t i = 0; i < m; ++i) v[i] = fabs(v[i] - med);
        qsort(v, m, sizeof(*v), compare_double);
        double mad = median_sorted(v, m);
        /* MAD нормального распределения = 0.6745σ; нижняя граница MAD эквивалентна
           LOG_SIGMA_FLOOR, чтобы вырожденная база не делала всё «аномалией». */
        double mad_floor = MAD_LIMIT_FACTOR * LOG_SIGMA_FLOOR;
        if (mad < mad_floor) mad = mad_floor;
        log_limit = med + factor * mad / MAD_LIMIT_FACTOR;
        free(v);
    } else { /* IQR */
        double *v = malloc((bend - bbegin) * sizeof(*v));
        if (!v) return 0;
        size_t m = 0;
        for (size_t i = bbegin; i < bend; ++i) {
            if (d->records[i].packets == 0) continue;
            v[m++] = log1p(record_metric(&d->records[i], metric));
        }
        qsort(v, m, sizeof(*v), compare_double);
        double q1 = median_sorted(v, m / 2);
        double q3 = median_sorted(v + (m + 1) / 2, m - (m + 1) / 2);
        double iqr = q3 - q1;
        /* Если квартили совпали, IQR = 0: вместо подмены другим методом
           берём минимальный разброс, эквивалентный LOG_SIGMA_FLOOR. */
        if (iqr < NORMAL_IQR_TO_SIGMA * LOG_SIGMA_FLOOR)
            iqr = NORMAL_IQR_TO_SIGMA * LOG_SIGMA_FLOOR;
        log_limit = q3 + IQR_FACTOR * iqr;
        free(v);
    }

    double raw = expm1(log_limit);
    *limit = isfinite(raw) ? raw : 1.0e12;
    *baseline_n = n;
    return 1;
}

/* Последовательный CUSUM по всему набору. flags[i] = 1, когда S⁺ > H; S⁺ обнуляется
   на пустых интервалах. Граница в limit — информативная (см. compute_limit). */
static int cusum_detect(const TrafficDataset *d, size_t bbegin, size_t bend,
                        int metric, double h_factor, double noise,
                        unsigned char *flags, double *limit, size_t *baseline_n) {
    double mu, sigma;
    size_t n;
    if (!baseline_stats(d, bbegin, bend, metric, &mu, &sigma, &n)) return 0;
    double K = CUSUM_K * sigma, H = h_factor * sigma;
    double S = 0.0;
    for (size_t i = 0; i < d->count; ++i) {
        flags[i] = 0;
        if (d->records[i].packets == 0) { S = 0.0; continue; }
        double v = log1p(record_metric(&d->records[i], metric));
        S += (v - mu) - K;
        if (S < 0.0) S = 0.0;
        double x = record_metric(&d->records[i], metric);
        if (S > H && x >= noise) flags[i] = 1;
    }
    double raw = expm1(mu + K + H);
    *limit = isfinite(raw) ? (raw < noise ? noise : raw) : 1.0e12;
    *baseline_n = n;
    return 1;
}

int anomaly_detect(const TrafficDataset *dataset, BaselineRange baseline,
                   AnomalyMethod method, double factor,
                   unsigned char *flags, AnomalyLimits *limits) {
    if (!dataset || !dataset->records || dataset->count == 0 || !flags || !limits ||
        method < ANOMALY_THRESHOLD || method > ANOMALY_MAD) return 0;
    if ((method == ANOMALY_THRESHOLD || method == ANOMALY_CUSUM || method == ANOMALY_MAD) &&
        (!isfinite(factor) || factor <= 0.0)) return 0;
    size_t bbegin, bend;
    if (!baseline_resolve(dataset, baseline, &bbegin, &bend)) return 0;

    if (method == ANOMALY_CUSUM) {
        for (int s = 0; s < ANOMALY_SIGNALS; ++s) {
            if (!cusum_detect(dataset, bbegin, bend, metric_ids[s], factor,
                              noise_floor[s], flags + (size_t)s * dataset->count,
                              &limits->limit[s], &limits->baseline_n)) return 0;
        }
        return 1;
    }

    for (int s = 0; s < ANOMALY_SIGNALS; ++s) {
        double lim;
        if (!compute_limit(dataset, bbegin, bend, metric_ids[s], method, factor,
                           &lim, &limits->baseline_n)) return 0;
        limits->limit[s] = lim < noise_floor[s] ? noise_floor[s] : lim;
    }
    for (size_t i = 0; i < dataset->count; ++i)
        for (int s = 0; s < ANOMALY_SIGNALS; ++s) {
            double x = record_metric(&dataset->records[i], metric_ids[s]);
            flags[i * ANOMALY_SIGNALS + s] =
                (dataset->records[i].packets > 0 && x >= noise_floor[s] &&
                 x > limits->limit[s]) ? 1 : 0;
        }
    return 1;
}

int baseline_auto(const TrafficDataset *d, BaselineRange *out, double *gap_out) {
    if (!d || !d->records || !out) return 0;
    size_t n = d->count;
    double *v = malloc(n * sizeof(*v));
    if (!v) return 0;
    for (size_t i = 0; i < n; ++i) v[i] = log1p((double)d->records[i].packets);

    /* Активные интервалы (packets > 0): их позиции и значения. */
    size_t *act = malloc(n * sizeof(*act));
    if (!act) { free(v); return 0; }
    size_t na = 0;
    for (size_t i = 0; i < n; ++i)
        if (d->records[i].packets > 0) act[na++] = i;
    if (na < MIN_BASELINE_INTERVALS) { free(v); free(act); return 0; }

    /* Медиана всех активных — для оценки «замаскированности» базы. */
    double *av = malloc(na * sizeof(*av));
    if (!av) { free(v); free(act); return 0; }
    for (size_t i = 0; i < na; ++i) av[i] = v[act[i]];
    qsort(av, na, sizeof(*av), compare_double);
    double med = median_sorted(av, na);

    /* Окно из AUTO_BASE_WINDOW подряд идущих активных интервалов с наименьшим
       пиком (по лог-значениям); при равенстве — с наименьшим средним. */
    double best_peak = 0.0, best_mean = 0.0;
    size_t best_pos = 0;
    int have = 0;
    for (size_t s = 0; s + AUTO_BASE_WINDOW <= na; ++s) {
        double peak = 0.0, sum = 0.0;
        for (size_t j = 0; j < AUTO_BASE_WINDOW; ++j) {
            double x = v[act[s + j]];
            if (!j || x > peak) peak = x;
            sum += x;
        }
        double mean = sum / (double)AUTO_BASE_WINDOW;
        if (!have || peak < best_peak || (peak == best_peak && mean < best_mean)) {
            best_peak = peak; best_mean = mean; best_pos = s; have = 1;
        }
    }
    if (!have) { free(v); free(act); free(av); return 0; }
    out->begin = act[best_pos];
    out->end = act[best_pos + AUTO_BASE_WINDOW - 1] + 1;
    if (gap_out) *gap_out = med - best_mean;
    free(v); free(act); free(av);
    return 1;
}