#ifndef DETECTION_H
#define DETECTION_H
#include <stddef.h>
#include "traffic.h"
#include "anomaly.h"

/* Результат классификации интервала. */
typedef enum {
    LBL_NORMAL = 0, LBL_UDP, LBL_ICMP, LBL_SYN, LBL_MIXED,
    LBL_SHORT, LBL_BULK, LBL_OTHER, LBL_COUNT
} Label;

const char *label_name(Label label);
const char *label_note(Label label);
int label_is_flood(Label label);

/* Эвристическая классификация: выброс + доминирующий протокол + серия.
   labels — массив dataset->count элементов. Возвращает 0, если базу построить нельзя. */
int classify_intervals(const TrafficDataset *dataset, BaselineRange baseline,
                       Label *labels, AnomalyLimits *limits);

typedef struct {
    size_t active_total;    /* активных интервалов (packets > 0) */
    size_t idle_skipped;    /* пустых интервалов, не участвующих в анализе */
    size_t baseline_n;      /* интервалов в начальной оценке */
    size_t baseline_active; /* активных интервалов в базе */
    size_t flagged;
} EwmaInfo;

/* EWMA на шкале ln(1+x) с гистерезисом. flags[i] = 1 для всплеска; baseline_out и
   limit_out (необязательные) — база и порог в пакетах для каждого интервала. */
int ewma_detect(const TrafficDataset *dataset, double alpha, double multiplier,
                BaselineRange baseline, unsigned char *flags, double *baseline_out, double *limit_out,
                EwmaInfo *info);
#endif
