#include <math.h>
#include <stdio.h>
#include <string.h>
#include "chart.h"

static const double COL[LBL_COUNT][3] = {
    {0.61, 0.72, 0.83},  /* норма */
    {0.90, 0.49, 0.13},  /* UDP */
    {0.15, 0.68, 0.38},  /* ICMP */
    {0.56, 0.27, 0.68},  /* SYN */
    {0.75, 0.22, 0.17},  /* смешанная */
    {0.95, 0.77, 0.06},  /* короткий */
    {0.16, 0.50, 0.73},  /* bulk */
    {0.50, 0.55, 0.55},  /* прочее */
};
static const char *HEX[LBL_COUNT] = {"#9bb8d3", "#e67e22", "#27ae60", "#8e44ad", "#c0392b", "#f1c40f", "#2980b9", "#7f8c8d"};

void label_color(Label l, double *r, double *g, double *b) {
    if ((int)l < 0 || l >= LBL_COUNT) l = LBL_NORMAL;
    *r = COL[l][0]; *g = COL[l][1]; *b = COL[l][2];
}
const char *label_color_hex(Label l) { return ((int)l >= 0 && l < LBL_COUNT) ? HEX[l] : HEX[0]; }

void chart_plot_rect(double w, double h, PlotRect *p) {
    p->l = 72; p->t = 30; p->r = w - 18; p->b = h - 62;
    if (p->r < p->l + 10) p->r = p->l + 10;
    if (p->b < p->t + 10) p->b = p->t + 10;
}

double chart_px_to_index(const ChartView *v, double w, double h, double px) {
    PlotRect p; chart_plot_rect(w, h, &p);
    return v->x0 + (px - p.l) / (p.r - p.l) * (v->x1 - v->x0);
}

static void text(cairo_t *cr, double x, double y, const char *s, double size, int bold, int align /*0 l,1 c,2 r*/) {
    cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, bold ? CAIRO_FONT_WEIGHT_BOLD : CAIRO_FONT_WEIGHT_NORMAL);
    cairo_set_font_size(cr, size);
    cairo_text_extents_t e; cairo_text_extents(cr, s, &e);
    double dx = align == 1 ? -e.width / 2 : align == 2 ? -e.width : 0;
    cairo_move_to(cr, x + dx - e.x_bearing * 0, y); cairo_show_text(cr, s);
}

static double nice_step(double range, int ticks) {
    double raw = range / ticks, mag = pow(10, floor(log10(raw))), f = raw / mag;
    return (f < 1.5 ? 1 : f < 3.5 ? 2 : f < 7.5 ? 5 : 10) * mag;
}

static void fmt_num(char *b, size_t n, double v) {
    if (v >= 1e6) snprintf(b, n, "%.1f M", v / 1e6);
    else if (v >= 1e4) snprintf(b, n, "%.0f k", v / 1e3);
    else if (v >= 1e3) snprintf(b, n, "%.1f k", v / 1e3);
    else snprintf(b, n, "%.0f", v);
}

void chart_draw(cairo_t *cr, const ChartView *v, double w, double h) {
    cairo_set_source_rgb(cr, 1, 1, 1); cairo_paint(cr);
    if (!v->d || !v->d->count) {
        cairo_set_source_rgb(cr, 0.45, 0.45, 0.5);
        text(cr, w / 2, h / 2 - 8, "Откройте PCAP или CSV", 20, 1, 1);
        text(cr, w / 2, h / 2 + 20, "кнопка «Открыть» или перетащите файл в окно", 13, 0, 1);
        return;
    }
    const TrafficDataset *d = v->d; const Analysis *a = (v->a && v->a->ok) ? v->a : NULL;
    PlotRect P; chart_plot_rect(w, h, &P);
    double pw = P.r - P.l, ph = P.b - P.t, span = v->x1 - v->x0;
    if (span < 1) span = 1;
    #define XPX(i) (P.l + ((i) - v->x0) / span * pw)

    size_t i0 = v->x0 < 0 ? 0 : (size_t)v->x0, i1 = (size_t)ceil(v->x1) > d->count ? d->count : (size_t)ceil(v->x1);
    double ymax = 1;
    for (size_t i = i0; i < i1; i++) if ((double)d->records[i].packets > ymax) ymax = (double)d->records[i].packets;
    if (a) for (size_t i = i0; i < i1; i++) if (a->limit[i] > 0 && a->limit[i] < ymax * 3 && a->limit[i] > ymax) ymax = a->limit[i];
    ymax *= 1.08;
    double lmax = log10(1 + ymax);
    #define YPX(val) (v->log_scale ? P.b - log10(1 + (val)) / lmax * ph : P.b - (val) / ymax * ph)

    cairo_save(cr); cairo_rectangle(cr, P.l, P.t, pw, ph); cairo_clip(cr);

    /* база */
    if (a) {
        size_t bb, be; baseline_resolve(d, a->baseline, &bb, &be);
        double xa = XPX((double)bb), xb = XPX((double)be);
        cairo_set_source_rgba(cr, 0.25, 0.35, 0.50, 0.10);
        cairo_rectangle(cr, xa, P.t, xb - xa, ph); cairo_fill(cr);
        cairo_set_source_rgba(cr, 0.25, 0.35, 0.50, 0.55); cairo_set_line_width(cr, 1);
        cairo_move_to(cr, xa + 0.5, P.t); cairo_line_to(cr, xa + 0.5, P.b); cairo_move_to(cr, xb - 0.5, P.t); cairo_line_to(cr, xb - 0.5, P.b); cairo_stroke(cr);
    }
    /* эпизоды */
    if (a) for (size_t k = 0; k < a->nseg; k++) {
        const Segment *s = &a->segments[k]; double r, g, b; label_color(s->label, &r, &g, &b);
        double xa = XPX((double)s->first), xb = XPX((double)s->last + 1);
        cairo_set_source_rgba(cr, r, g, b, 0.16);
        cairo_rectangle(cr, xa, P.t, xb - xa, ph); cairo_fill(cr);
    }
    /* сетка Y */
    cairo_set_line_width(cr, 1); cairo_set_source_rgb(cr, 0.90, 0.91, 0.93);
    if (v->log_scale) { for (double t = 1; t <= ymax; t *= 10) { double y = YPX(t); cairo_move_to(cr, P.l, y); cairo_line_to(cr, P.r, y); } }
    else { double st = nice_step(ymax, 5); for (double t = 0; t <= ymax; t += st) { double y = YPX(t); cairo_move_to(cr, P.l, y); cairo_line_to(cr, P.r, y); } }
    cairo_stroke(cr);

    /* столбцы: общий трафик, цвет — по метке */
    double bw = pw / span; if (bw < 1.0) bw = 1.0;
    for (size_t i = i0; i < i1; i++) {
        double val = (double)d->records[i].packets; if (val <= 0) continue;
        Label l = a ? a->labels[i] : LBL_NORMAL; double r, g, b; label_color(l, &r, &g, &b);
        double x = XPX((double)i), y = YPX(val);
        cairo_set_source_rgb(cr, r, g, b);
        double gap = bw > 4 ? 0.6 : 0;
        cairo_rectangle(cr, x + gap, y, bw - 2 * gap, P.b - y); cairo_fill(cr);
    }
    /* линии протоколов */
    if (v->show_proto) {
        static const double pc[3][3] = {{0.90, 0.49, 0.13}, {0.15, 0.68, 0.38}, {0.56, 0.27, 0.68}};
        for (int m = 0; m < 3; m++) {
            cairo_set_source_rgb(cr, pc[m][0], pc[m][1], pc[m][2]); cairo_set_line_width(cr, 1.6);
            int started = 0;
            for (size_t i = i0 > 0 ? i0 - 1 : 0; i < i1 + 1 && i < d->count; i++) {
                const TrafficRecord *r = &d->records[i];
                double val = (double)(m == 0 ? r->udp : m == 1 ? r->icmp : r->syn);
                if (val <= 0) { started = 0; continue; }
                double x = XPX((double)i + 0.5), y = YPX(val);
                if (!started) { cairo_move_to(cr, x, y); started = 1; } else cairo_line_to(cr, x, y);
            }
            cairo_stroke(cr);
        }
    }
    /* порог и уровень EWMA */
    if (a) {
        static const double dash[2] = {6, 4};
        cairo_set_dash(cr, dash, 2, 0); cairo_set_line_width(cr, 1.5);
        for (int pass = 0; pass < 2; pass++) {
            const double *arr = pass ? a->base : a->limit;
            if (pass) cairo_set_source_rgb(cr, 0.10, 0.30, 0.55); else cairo_set_source_rgb(cr, 0.85, 0.15, 0.15);
            int started = 0;
            for (size_t i = i0; i < i1; i++) {
                if (arr[i] <= 0) { started = 0; continue; }
                double y = YPX(arr[i]), xa = XPX((double)i), xb = XPX((double)i + 1);
                if (!started) { cairo_move_to(cr, xa, y); started = 1; } else cairo_line_to(cr, xa, y);
                cairo_line_to(cr, xb, y);
            }
            cairo_stroke(cr);
        }
        cairo_set_dash(cr, NULL, 0, 0);
        /* маркеры всплесков выбранного метода */
        cairo_set_source_rgb(cr, 0.85, 0.1, 0.1);
        for (size_t i = i0; i < i1; i++) if (a->spike[i]) {
            double x = XPX((double)i + 0.5), y = P.t + 5;
            cairo_arc(cr, x, y, bw > 6 ? 2.6 : 1.8, 0, 6.2832); cairo_fill(cr);
        }
    }
    /* выделение базы мышью */
    if (v->sel_on) {
        double xa = XPX(fmin(v->sel_a, v->sel_b)), xb = XPX(fmax(v->sel_a, v->sel_b));
        cairo_set_source_rgba(cr, 0.2, 0.6, 0.3, 0.30); cairo_rectangle(cr, xa, P.t, xb - xa, ph); cairo_fill(cr);
        cairo_set_source_rgb(cr, 0.1, 0.5, 0.2); cairo_set_line_width(cr, 1.5);
        cairo_rectangle(cr, xa, P.t, xb - xa, ph); cairo_stroke(cr);
    }
    /* курсор */
    if (v->hover >= 0 && (size_t)v->hover < d->count) {
        double x = XPX((double)v->hover + 0.5);
        cairo_set_source_rgba(cr, 0, 0, 0, 0.45); cairo_set_line_width(cr, 1);
        cairo_move_to(cr, x, P.t); cairo_line_to(cr, x, P.b); cairo_stroke(cr);
    }
    cairo_restore(cr);

    /* подпись базы */
    if (a) {
        size_t bb, be; baseline_resolve(d, a->baseline, &bb, &be);
        double xa = fmax(XPX((double)bb), P.l), xb = fmin(XPX((double)be), P.r);
        if (xb - xa > 34) { cairo_set_source_rgb(cr, 0.25, 0.35, 0.50); text(cr, (xa + xb) / 2, P.t - 9, "база", 12, 1, 1); }
    }
    /* подписи эпизодов над графиком */
    if (a) for (size_t k = 0; k < a->nseg; k++) {
        const Segment *s = &a->segments[k]; double r, g, b; label_color(s->label, &r, &g, &b);
        double xa = fmax(XPX((double)s->first), P.l), xb = fmin(XPX((double)s->last + 1), P.r);
        if (xb - xa < 24) continue;
        cairo_set_source_rgb(cr, r * 0.75, g * 0.75, b * 0.75);
        const char *nm = label_name(s->label);
        cairo_text_extents_t e; cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_BOLD);
        cairo_set_font_size(cr, 12); cairo_text_extents(cr, nm, &e);
        if (e.width < xb - xa) text(cr, (xa + xb) / 2, P.t - 9, nm, 12, 1, 1);
    }
    /* рамка и оси */
    cairo_set_source_rgb(cr, 0.35, 0.35, 0.4); cairo_set_line_width(cr, 1);
    cairo_rectangle(cr, P.l + 0.5, P.t + 0.5, pw, ph); cairo_stroke(cr);
    char buf[96];
    if (v->log_scale) { for (double t = 1; t <= ymax; t *= 10) { fmt_num(buf, sizeof buf, t); text(cr, P.l - 8, YPX(t) + 4, buf, 11, 0, 2); } }
    else { double st = nice_step(ymax, 5); for (double t = 0; t <= ymax; t += st) { fmt_num(buf, sizeof buf, t); text(cr, P.l - 8, YPX(t) + 4, buf, 11, 0, 2); } }
    double st = nice_step(span, 10); if (st < 1) st = 1;
    for (double t = ceil(v->x0 / st) * st; t < v->x1; t += st) {
        size_t idx = (size_t)t; if (idx >= d->count) break;
        double x = XPX(t); cairo_move_to(cr, x, P.b); cairo_line_to(cr, x, P.b + 4); cairo_stroke(cr);
        snprintf(buf, sizeof buf, "%llu", (unsigned long long)d->records[idx].interval);
        text(cr, x, P.b + 17, buf, 11, 0, 1);
    }
    cairo_set_source_rgb(cr, 0.25, 0.25, 0.3);
    if (v->seconds) snprintf(buf, sizeof buf, "номер интервала (1 интервал = %u с)", v->seconds); else snprintf(buf, sizeof buf, "номер интервала");
    text(cr, (P.l + P.r) / 2, h - 8, buf, 12, 0, 1);
    cairo_save(cr); cairo_translate(cr, 16, (P.t + P.b) / 2); cairo_rotate(cr, -M_PI / 2);
    text(cr, 0, 0, v->log_scale ? "пакетов / интервал (лог. шкала)" : "пакетов / интервал", 12, 0, 1); cairo_restore(cr);

    /* легенда */
    {
        typedef struct { const char *t; double c[3]; int kind; } Item; /* kind: 0 прямоугольник, 1 линия, 2 точка */
        Item it[8]; int n = 0;
        int has_base = 0;
        if (a) for (size_t i = 0; i < d->count; i++) if (a->base[i] > 0) { has_base = 1; break; }
        it[n++] = (Item){"трафик", {COL[0][0], COL[0][1], COL[0][2]}, 0};
        if (a) {
            it[n++] = (Item){"порог", {0.85, 0.15, 0.15}, 1};
            if (has_base) it[n++] = (Item){"уровень EWMA", {0.10, 0.30, 0.55}, 1};
            it[n++] = (Item){"всплеск", {0.85, 0.1, 0.1}, 2};
            it[n++] = (Item){"база", {0.25, 0.35, 0.50}, 0};
        }
        if (v->show_proto) { it[n++] = (Item){"UDP", {0.90, 0.49, 0.13}, 1}; it[n++] = (Item){"ICMP", {0.15, 0.68, 0.38}, 1}; it[n++] = (Item){"SYN", {0.56, 0.27, 0.68}, 1}; }
        double lx = P.l + 4, ly = P.b + 33;
        for (int k = 0; k < n; k++) {
            cairo_set_source_rgb(cr, it[k].c[0], it[k].c[1], it[k].c[2]);
            if (it[k].kind == 2) { cairo_arc(cr, lx + 7, ly - 4, 3.2, 0, 6.2832); cairo_fill(cr); }
            else if (it[k].kind == 1) { cairo_set_line_width(cr, 2); cairo_move_to(cr, lx, ly - 4); cairo_line_to(cr, lx + 16, ly - 4); cairo_stroke(cr); }
            else { cairo_rectangle(cr, lx + 1, ly - 9, 14, 10); cairo_fill(cr); }
            cairo_set_source_rgb(cr, 0.25, 0.25, 0.3);
            text(cr, lx + 22, ly, it[k].t, 11, 0, 0);
            cairo_text_extents_t te; cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_NORMAL);
            cairo_set_font_size(cr, 11); cairo_text_extents(cr, it[k].t, &te);
            lx += 22 + te.x_advance + 18;
        }
    }

    /* подсказка */
    if (v->hover >= 0 && (size_t)v->hover < d->count) {
        const TrafficRecord *r = &d->records[v->hover];
        char l[5][96]; int n = 0;
        snprintf(l[n++], 96, "Интервал %llu", (unsigned long long)r->interval);
        if (v->seconds) snprintf(l[n++], 96, "время %llu–%llu с", (unsigned long long)(r->interval - 1) * v->seconds, (unsigned long long)r->interval * v->seconds);
        snprintf(l[n++], 96, "пакетов %llu (UDP %llu, ICMP %llu, SYN %llu)", (unsigned long long)r->packets,
                 (unsigned long long)r->udp, (unsigned long long)r->icmp, (unsigned long long)r->syn);
        snprintf(l[n++], 96, "ср. пакет %.0f Б, источников %llu", r->packets ? (double)r->bytes / (double)r->packets : 0.0, (unsigned long long)r->unique_ips);
        if (a) snprintf(l[n++], 96, "%s%s", a->labels[v->hover] != LBL_NORMAL ? label_name(a->labels[v->hover]) : "норма", a->spike[v->hover] ? " • всплеск" : "");
        double bwid = 0, lh = 16;
        cairo_select_font_face(cr, "Sans", CAIRO_FONT_SLANT_NORMAL, CAIRO_FONT_WEIGHT_NORMAL); cairo_set_font_size(cr, 12);
        for (int k = 0; k < n; k++) { cairo_text_extents_t e; cairo_text_extents(cr, l[k], &e); if (e.width > bwid) bwid = e.width; }
        double bx = XPX((double)v->hover + 0.5) + 14, by = P.t + 10;
        if (bx + bwid + 16 > P.r) bx = XPX((double)v->hover + 0.5) - bwid - 30;
        cairo_set_source_rgba(cr, 0.12, 0.13, 0.18, 0.92); cairo_rectangle(cr, bx, by, bwid + 16, lh * n + 10); cairo_fill(cr);
        cairo_set_source_rgb(cr, 1, 1, 1);
        for (int k = 0; k < n; k++) text(cr, bx + 8, by + 18 + k * lh, l[k], 12, k == 0, 0);
    }
}

int chart_save_png(const char *path, const ChartView *v, int w, int h) {
    cairo_surface_t *s = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, w, h);
    cairo_t *cr = cairo_create(s);
    ChartView c = *v; c.hover = -1; c.sel_on = 0;
    chart_draw(cr, &c, w, h);
    cairo_destroy(cr);
    int ok = cairo_surface_write_to_png(s, path) == CAIRO_STATUS_SUCCESS;
    cairo_surface_destroy(s);
    return ok;
}
