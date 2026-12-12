#ifndef REPORT_H
#define REPORT_H
#include <stdio.h>
#include "traffic.h"
#include "analysis.h"

/* Описательная статистика набора (для вкладки «Статистика» и отчёта). */
void write_stats(FILE *out, const TrafficDataset *d);
/* Полный текстовый отчёт: параметры, база, эпизоды, статистика. seconds — длина интервала (0 — неизвестна). */
void write_report(FILE *out, const char *source, unsigned seconds, const TrafficDataset *d,
                  const AnalysisParams *p, const Analysis *a);
int export_report(const char *path, const char *source, unsigned seconds, const TrafficDataset *d,
                  const AnalysisParams *p, const Analysis *a);
/* CSV по интервалам: interval,packets,tcp,udp,icmp,syn,bytes,unique_ips,spike,label */
int export_intervals_csv(const char *path, const TrafficDataset *d, const Analysis *a);
#endif
