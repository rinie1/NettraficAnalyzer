#include <stdlib.h>
#include <math.h>
#include "statistics.h"

double record_metric(const TrafficRecord *r, int metric) {
    switch (metric) {
        case 0: return (double)r->packets;
        case 1: return (double)r->bytes;
        case 2: return (double)r->tcp;
        case 3: return (double)r->udp;
        case 4: return (double)r->icmp;
        case 5: return (double)r->syn;
        case 6: return (double)r->unique_ips;
        case 7: return r->src_entropy;
        default: return 0.0;
    }
}

const char *metric_name(int metric) {
    static const char *names[] = {"Пакеты/интервал", "Байты/интервал", "TCP", "UDP",
                                  "ICMP", "SYN", "Уник. IP-источников", "Энтропия IP (наты)"};
    return (metric >= 0 && metric < 8) ? names[metric] : "Неизвестная метрика";
}

static int compare_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

size_t count_active_intervals(const TrafficDataset *dataset) {
    size_t active = 0;
    if (!dataset) return 0;
    for (size_t i = 0; i < dataset->count; i++)
        if (dataset->records[i].packets > 0) active++;
    return active;
}

static double median_sorted(const double *v, size_t n) {
    if (!n) return 0.0;
    return (n % 2) ? v[n / 2] : (v[n / 2 - 1] + v[n / 2]) / 2.0;
}

static int stats_impl(const TrafficDataset *dataset, int metric, int active_only,
                      DescriptiveStats *out) {
    if (!dataset || !out || dataset->count == 0 || metric < 0 || metric > 7)
        return 0;

    double *values = malloc(dataset->count * sizeof(*values));
    if (!values) return 0;

    size_t n = 0;
    double sum = 0.0, min = 0.0, max = 0.0;
    for (size_t i = 0; i < dataset->count; i++) {
        if (active_only && dataset->records[i].packets == 0) continue;
        values[n] = record_metric(&dataset->records[i], metric);
        sum += values[n];
        if (n == 0 || values[n] < min) min = values[n];
        if (n == 0 || values[n] > max) max = values[n];
        n++;
    }
    if (n == 0) { free(values); return 0; }

    double mean = sum / (double)n;
    double squared_sum = 0.0;
    for (size_t i = 0; i < n; i++) {
        double d = values[i] - mean;
        squared_sum += d * d;
    }

    qsort(values, n, sizeof(*values), compare_double);

    out->mean = mean;
    out->median = median_sorted(values, n);
    out->variance = squared_sum / (double)n; /* генеральная дисперсия */
    out->stddev = sqrt(out->variance);
    out->min = min;
    out->max = max;

    free(values);
    return 1;
}

int calculate_stats(const TrafficDataset *dataset, int metric, DescriptiveStats *out) {
    return stats_impl(dataset, metric, 0, out);
}

int calculate_stats_active(const TrafficDataset *dataset, int metric, DescriptiveStats *out) {
    return stats_impl(dataset, metric, 1, out);
}