#ifndef ANALYSIS_H
#define ANALYSIS_H
#include <stddef.h>
#include "traffic.h"
#include "anomaly.h"
#include "detection.h"

typedef enum { SPIKE_THRESHOLD = 1, SPIKE_ZSCORE = 2, SPIKE_IQR = 3, SPIKE_EWMA = 4,
               SPIKE_CUSUM = 5, SPIKE_MAD = 6 } SpikeMethod;
typedef enum { BASE_AUTO = 0, BASE_ALL = 1, BASE_MANUAL = 2 } BaselineMode;

typedef struct {
    SpikeMethod method;
    double threshold_factor;  /* только SPIKE_THRESHOLD */
    double alpha;             /* только SPIKE_EWMA, (0;1] */
    double ewma_multiplier;   /* только SPIKE_EWMA, > 1 */
    BaselineMode base_mode;
    uint64_t manual_first, manual_last; /* номера интервалов для BASE_MANUAL */
} AnalysisParams;

/* Эпизод — подряд идущие интервалы с одной меткой (провал до 2 интервалов допускается). */
typedef struct {
    size_t first, last;       /* индексы записей */
    Label label;
    size_t intervals;         /* интервалов с этой меткой */
    uint64_t peak;            /* максимум пакетов в интервале */
    double mean;              /* среднее пакетов по активным интервалам эпизода */
    uint64_t total;           /* всего пакетов */
} Segment;

typedef struct {
    int ok;
    char error[200];
    size_t n;
    Label *labels;            /* n */
    unsigned char *spike;     /* n: всплеск выбранным методом */
    double *limit;            /* n: порог в пакетах (0 — нет) */
    double *base;             /* n: уровень EWMA в пакетах (0 — нет) */
    Segment *segments; size_t nseg;
    BaselineRange baseline;   /* реально использованная база */
    size_t baseline_active;
    int baseline_auto;        /* база подобрана автоматически */
    double masking_ratio;     /* во сколько раз медиана набора выше спокойного участка */
    size_t spikes, floods;
    size_t minor;             /* одиночных всплесков без признаков flood, не вынесенных в эпизоды */    /* интервалов-всплесков; интервалов с меткой flood */
} Analysis;

void analysis_params_default(AnalysisParams *p);
int analysis_run(const TrafficDataset *d, const AnalysisParams *p, Analysis *out);
void analysis_free(Analysis *a);
const char *spike_method_name(SpikeMethod m);

#endif
