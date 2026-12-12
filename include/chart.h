#ifndef CHART_H
#define CHART_H
#include <cairo.h>
#include "traffic.h"
#include "analysis.h"

typedef struct {
    const TrafficDataset *d;
    const Analysis *a;          /* может быть NULL (данные загружены, анализ не удался) */
    double x0, x1;              /* видимый диапазон индексов записей [x0, x1) */
    int log_scale;              /* логарифмическая шкала Y */
    int show_proto;             /* линии UDP / ICMP / SYN */
    int hover;                  /* индекс записи под курсором или -1 */
    int sel_on;                 /* идёт выделение базы мышью */
    double sel_a, sel_b;        /* границы выделения в индексах */
    unsigned seconds;           /* длина интервала, 0 — неизвестна */
} ChartView;

typedef struct { double l, t, r, b; } PlotRect;

void chart_plot_rect(double w, double h, PlotRect *p);
double chart_px_to_index(const ChartView *v, double w, double h, double px);
void chart_draw(cairo_t *cr, const ChartView *v, double w, double h);
/* Цвет метки: rgb 0..1. */
void label_color(Label l, double *r, double *g, double *b);
const char *label_color_hex(Label l);
int chart_save_png(const char *path, const ChartView *v, int w, int h);

#endif
