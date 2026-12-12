#ifndef STATISTICS_H
#define STATISTICS_H

#include "traffic.h"

typedef struct {
    double mean;
    double median;
    double variance;
    double stddev;
    double min;
    double max;
} DescriptiveStats;

/* metric: 0=packets, 1=bytes, 2=tcp, 3=udp, 4=icmp, 5=syn, 6=unique_ips, 7=src_entropy */
int calculate_stats(const TrafficDataset *dataset, int metric, DescriptiveStats *out);
/* То же, но только по активным интервалам (packets > 0). Нужно для разреженного
   трафика, где пустые интервалы делают среднее и медиану неинформативными. */
int calculate_stats_active(const TrafficDataset *dataset, int metric, DescriptiveStats *out);
size_t count_active_intervals(const TrafficDataset *dataset);
const char *metric_name(int metric);
double record_metric(const TrafficRecord *record, int metric);

#endif
