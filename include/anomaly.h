#ifndef ANOMALY_H
#define ANOMALY_H

#include <stddef.h>
#include "traffic.h"

typedef enum {
    ANOMALY_THRESHOLD = 1,
    ANOMALY_ZSCORE = 2,
    ANOMALY_IQR = 3,
    ANOMALY_CUSUM = 4,   /* детектор разладки Пейджа, параметр — порог H в сигмах */
    ANOMALY_MAD = 5      /* модифицированный Z-score по медиане и MAD, параметр — k */
} AnomalyMethod;

/* Анализируемые сигналы: общий поток, UDP, ICMP, TCP SYN, уникальные IP, энтропия IP. */
typedef enum {
    SIGNAL_PACKETS = 0,
    SIGNAL_UDP = 1,
    SIGNAL_ICMP = 2,
    SIGNAL_SYN = 3,
    SIGNAL_SRCIPS = 4,
    SIGNAL_ENTROPY = 5,
    ANOMALY_SIGNALS = 6
} AnomalySignal;

typedef struct {
    double limit[ANOMALY_SIGNALS]; /* верхняя граница в исходных единицах (с учётом шумового минимума) */
    size_t baseline_n;             /* активных интервалов в базе */
} AnomalyLimits;

/* Ядро без вывода. База — активные интервалы (packets > 0) внутри диапазона
   baseline (end == 0 — весь набор), шкала ln(1+x). flags — массив count*ANOMALY_SIGNALS
   байт: flags[i*ANOMALY_SIGNALS + s] = 1, если сигнал s интервала i выше границы.
   CUSUM — последовательный: граница одна на весь набор, flags по сигналам аналогично.
   Возвращает 0, если базу построить нельзя. */
int anomaly_detect(const TrafficDataset *dataset, BaselineRange baseline,
                   AnomalyMethod method, double threshold_factor,
                   unsigned char *flags, AnomalyLimits *limits);

/* Автоподбор базы: самое «спокойное» окно из подряд идущих активных интервалов
   (наименьший пик, затем наименьшее среднее на шкале ln(1+x)). *gap_out — на сколько
   (в ln) медиана всех активных интервалов выше окна; большое значение означает, что
   база «весь набор» состояла бы в основном из самой атаки. Возвращает 0, если
   активных интервалов слишком мало. */
int baseline_auto(const TrafficDataset *dataset, BaselineRange *out, double *gap_out);

#endif