#include <gtk/gtk.h>
#include <math.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include "gui.h"
#include "traffic.h"
#include "csv_io.h"
#include "pcap_io.h"
#include "analysis.h"
#include "chart.h"
#include "report.h"
#include "statistics.h"

typedef struct {
    GtkWidget *win, *header, *draw, *summary, *status, *spinner, *btn_reload;
    GtkWidget *combo_method, *spin_factor, *spin_alpha, *spin_mult, *row_factor, *row_alpha, *row_mult;
    GtkWidget *rb_auto, *rb_all, *rb_manual, *spin_first, *spin_last, *lbl_base, *spin_sec;
    GtkWidget *chk_log, *chk_proto, *tree_ep, *tree_iv, *txt_stats;
    GtkListStore *st_ep, *st_iv;
    TrafficDataset ds;
    Analysis an;
    AnalysisParams p;
    ChartView cv;
    char path[1024];
    unsigned seconds;
    int loaded, updating;
    int drag; /* 0 нет, 1 выбор базы, 2 сдвиг */
    double pan_px, pan_x0, pan_x1;
} App;

static void refresh_all(App *app);

/* ------------------------------------------------------------------ */
static void set_status(App *app, const char *s) { gtk_label_set_text(GTK_LABEL(app->status), s); }

static void show_error(App *app, const char *msg) {
    GtkWidget *d = gtk_message_dialog_new(GTK_WINDOW(app->win), GTK_DIALOG_MODAL, GTK_MESSAGE_ERROR, GTK_BUTTONS_CLOSE, "%s", msg);
    gtk_dialog_run(GTK_DIALOG(d)); gtk_widget_destroy(d);
}

static void params_from_ui(App *app) {
    AnalysisParams *p = &app->p;
    p->method = (SpikeMethod)(gtk_combo_box_get_active(GTK_COMBO_BOX(app->combo_method)) + 1);
    p->threshold_factor = gtk_spin_button_get_value(GTK_SPIN_BUTTON(app->spin_factor));
    p->alpha = gtk_spin_button_get_value(GTK_SPIN_BUTTON(app->spin_alpha));
    p->ewma_multiplier = gtk_spin_button_get_value(GTK_SPIN_BUTTON(app->spin_mult));
    p->base_mode = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->rb_all)) ? BASE_ALL
                 : gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->rb_manual)) ? BASE_MANUAL : BASE_AUTO;
    uint64_t a = (uint64_t)gtk_spin_button_get_value(GTK_SPIN_BUTTON(app->spin_first));
    uint64_t b = (uint64_t)gtk_spin_button_get_value(GTK_SPIN_BUTTON(app->spin_last));
    p->manual_first = a < b ? a : b; p->manual_last = a < b ? b : a;
}

static void fill_episodes(App *app) {
    gtk_list_store_clear(app->st_ep);
    const Analysis *a = &app->an; if (!a->ok) return;
    for (size_t i = 0; i < a->nseg; i++) {
        const Segment *s = &a->segments[i];
        unsigned long long f = app->ds.records[s->first].interval, l = app->ds.records[s->last].interval;
        char mk[160], st[24], en[24], du[40], pk[24], me[24];
        snprintf(mk, sizeof mk, "<span foreground=\"%s\">■</span> <b>%s</b>", label_color_hex(s->label), label_name(s->label));
        snprintf(st, sizeof st, "%llu", f); snprintf(en, sizeof en, "%llu", l);
        if (app->seconds) snprintf(du, sizeof du, "%llu с", (l - f + 1) * app->seconds); else snprintf(du, sizeof du, "%llu инт.", l - f + 1);
        snprintf(pk, sizeof pk, "%llu", (unsigned long long)s->peak); snprintf(me, sizeof me, "%.0f", s->mean);
        GtkTreeIter it; gtk_list_store_append(app->st_ep, &it);
        gtk_list_store_set(app->st_ep, &it, 0, mk, 1, st, 2, en, 3, du, 4, pk, 5, me, 6, label_note(s->label), 7, (int)i, -1);
    }
}

static void fill_intervals(App *app) {
    gtk_list_store_clear(app->st_iv);
    const Analysis *a = &app->an;
    for (size_t i = 0; i < app->ds.count; i++) {
        const TrafficRecord *r = &app->ds.records[i];
        if (!r->packets) continue;
        char b[8][32];
        snprintf(b[0], 32, "%llu", (unsigned long long)r->interval); snprintf(b[1], 32, "%llu", (unsigned long long)r->packets);
        snprintf(b[2], 32, "%llu", (unsigned long long)r->udp); snprintf(b[3], 32, "%llu", (unsigned long long)r->icmp);
        snprintf(b[4], 32, "%llu", (unsigned long long)r->syn); snprintf(b[5], 32, "%.0f", (double)r->bytes / (double)r->packets);
        snprintf(b[6], 32, "%llu", (unsigned long long)r->unique_ips);
        GtkTreeIter it; gtk_list_store_append(app->st_iv, &it);
        gtk_list_store_set(app->st_iv, &it, 0, b[0], 1, b[1], 2, b[2], 3, b[3], 4, b[4], 5, b[5], 6, b[6],
                           7, (a->ok && a->spike[i]) ? "●" : "", 8, (a->ok && a->labels[i]) ? label_name(a->labels[i]) : "", 9, (int)i, -1);
    }
}

static void fill_summary(App *app) {
    const Analysis *a = &app->an;
    GString *g = g_string_new(NULL);
    if (!a->ok) {
        char *e = g_markup_escape_text(a->error, -1);
        g_string_append_printf(g, "<span size='large' foreground='#b03a2e'><b>%s</b></span>", e); g_free(e);
    } else {
        size_t fl = 0; for (size_t i = 0; i < a->nseg; i++) if (label_is_flood(a->segments[i].label)) fl++;
        if (fl) {
            g_string_append_printf(g, "<span size='large'><b>Признаки flood: %zu эпизод%s</b></span>   ", fl, fl == 1 ? "" : (fl < 5 ? "а" : "ов"));
            for (size_t i = 0; i < a->nseg; i++) {
                const Segment *s = &a->segments[i]; if (!label_is_flood(s->label)) continue;
                g_string_append_printf(g, "<span foreground='%s'>■</span> %s %llu–%llu   ", label_color_hex(s->label), label_name(s->label),
                                       (unsigned long long)app->ds.records[s->first].interval, (unsigned long long)app->ds.records[s->last].interval);
            }
        } else g_string_append(g, "<span size='large'><b>Устойчивых признаков flood не найдено</b></span>");
        size_t other = a->nseg > fl ? a->nseg - fl : 0;
        if (other) g_string_append_printf(g, "\n<small>Ещё эпизодов без признаков flood: %zu (slow-атаки, передача данных, короткие всплески) — см. таблицу.</small>", other);
        if (a->minor) g_string_append_printf(g, "\n<small>Одиночных мелких всплесков без признаков flood: %zu (в таблице эпизодов не показаны, на графике — тёмные столбцы).</small>", a->minor);
        g_string_append_printf(g, "\n<small>Всплесков методом «%s»: %zu из %zu активных интервалов.</small>",
                               spike_method_name(app->p.method), a->spikes, count_active_intervals(&app->ds));
    }
    gtk_label_set_markup(GTK_LABEL(app->summary), g->str);
    g_string_free(g, TRUE);
}

static void fill_stats(App *app) {
    char *buf = NULL; size_t sz = 0;
    FILE *f = open_memstream(&buf, &sz);
    if (f) { write_stats(f, &app->ds); fclose(f); gtk_text_buffer_set_text(gtk_text_view_get_buffer(GTK_TEXT_VIEW(app->txt_stats)), buf, -1); free(buf); }
}

static void update_method_rows(App *app) {
    int m = gtk_combo_box_get_active(GTK_COMBO_BOX(app->combo_method)) + 1;
    gtk_widget_set_visible(app->row_factor, m == SPIKE_THRESHOLD || m == SPIKE_MAD);
    gtk_widget_set_visible(app->row_alpha, m == SPIKE_EWMA);
    gtk_widget_set_visible(app->row_mult, m == SPIKE_EWMA);
}

static void refresh_all(App *app) {
    if (app->updating) return;
    params_from_ui(app);
    update_method_rows(app);
    analysis_free(&app->an);
    if (app->loaded) analysis_run(&app->ds, &app->p, &app->an);
    app->cv.d = app->loaded ? &app->ds : NULL;
    app->cv.a = app->an.ok ? &app->an : NULL;
    app->cv.seconds = app->seconds;
    app->cv.hover = -1; app->cv.sel_on = 0;
    app->cv.log_scale = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->chk_log));
    app->cv.show_proto = gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->chk_proto));
    if (app->loaded) {
        fill_summary(app); fill_episodes(app);
        fill_intervals(app); fill_stats(app);
        if (app->an.ok) {
            size_t bb, be; baseline_resolve(&app->ds, app->an.baseline, &bb, &be);
            char t[200];
            snprintf(t, sizeof t, "Сейчас: интервалы %llu–%llu%s", (unsigned long long)app->ds.records[bb].interval,
                     (unsigned long long)app->ds.records[be - 1].interval, app->an.baseline_auto ? " (выбрано автоматически)" : "");
            gtk_label_set_text(GTK_LABEL(app->lbl_base), t);
            if (app->p.base_mode != BASE_MANUAL) { /* при переходе на ручной режим начинаем с текущей базы */
                app->updating = 1;
                gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_first), (double)app->ds.records[bb].interval);
                gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_last), (double)app->ds.records[be - 1].interval);
                app->updating = 0;
            }
        } else gtk_label_set_text(GTK_LABEL(app->lbl_base), "");
    } else gtk_label_set_markup(GTK_LABEL(app->summary), "<span size='large'><b>Откройте файл PCAP или CSV</b></span>");
    gtk_widget_queue_draw(app->draw);
}

static void on_param_changed(GtkWidget *w, gpointer data) { (void)w; refresh_all(data); }
static void on_radio_toggled(GtkToggleButton *b, gpointer data) { if (gtk_toggle_button_get_active(b)) refresh_all(data); }

static void reset_zoom(App *app) {
    app->cv.x0 = 0; app->cv.x1 = app->loaded ? (double)app->ds.count : 1;
    gtk_widget_queue_draw(app->draw);
}
static void on_reset_zoom(GtkWidget *w, gpointer data) { (void)w; reset_zoom(data); }

/* ---------------- загрузка в потоке ---------------- */
typedef struct { App *app; char *path; unsigned secs; int is_csv; TrafficDataset ds; char err[256]; int ok; } Job;

static void load_thread(GTask *task, gpointer src, gpointer data, GCancellable *c) {
    (void)src; (void)c; Job *j = data;
    dataset_init(&j->ds);
    j->ok = j->is_csv ? csv_load(j->path, &j->ds, j->err, sizeof j->err)
                      : pcap_load(j->path, j->secs, &j->ds, j->err, sizeof j->err);
    g_task_return_boolean(task, TRUE);
}

static void load_done(GObject *src, GAsyncResult *res, gpointer data) {
    (void)src; (void)res; Job *j = data; App *app = j->app;
    gtk_spinner_stop(GTK_SPINNER(app->spinner)); gtk_widget_hide(app->spinner);
    gtk_widget_set_sensitive(app->win, TRUE);
    if (j->ok) {
        dataset_free(&app->ds); app->ds = j->ds; app->loaded = 1;
        g_strlcpy(app->path, j->path, sizeof app->path);
        app->seconds = j->is_csv ? 0 : j->secs;
        app->updating = 1;
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->rb_auto), TRUE);
        double lo = (double)app->ds.records[0].interval, hi = (double)app->ds.records[app->ds.count - 1].interval;
        gtk_spin_button_set_range(GTK_SPIN_BUTTON(app->spin_first), lo, hi);
        gtk_spin_button_set_range(GTK_SPIN_BUTTON(app->spin_last), lo, hi);
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_first), lo);
        gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_last), hi);
        gtk_widget_set_sensitive(app->spin_sec, !j->is_csv); gtk_widget_set_sensitive(app->btn_reload, !j->is_csv);
        app->updating = 0;
        char *base = g_path_get_basename(app->path);
        char t[400]; snprintf(t, sizeof t, "%s — %zu интервалов", base, app->ds.count);
        gtk_header_bar_set_subtitle(GTK_HEADER_BAR(app->header), t); g_free(base);
        reset_zoom(app); refresh_all(app);
        set_status(app, "Колесо — масштаб · правая кнопка — сдвиг · левая, потянуть — задать базу · двойной щелчок — показать всё");
    } else {
        dataset_free(&j->ds);
        show_error(app, j->err[0] ? j->err : "Не удалось прочитать файл");
        set_status(app, "Ошибка чтения файла");
    }
    g_free(j->path); g_free(j);
}

static void load_file(App *app, const char *path) {
    Job *j = g_new0(Job, 1);
    j->app = app; j->path = g_strdup(path);
    j->secs = (unsigned)gtk_spin_button_get_value(GTK_SPIN_BUTTON(app->spin_sec));
    const char *dot = strrchr(path, '.');
    j->is_csv = dot && strcasecmp(dot, ".csv") == 0;
    gtk_widget_set_sensitive(app->win, FALSE);
    gtk_widget_show(app->spinner); gtk_spinner_start(GTK_SPINNER(app->spinner));
    set_status(app, "Чтение файла…");
    GTask *t = g_task_new(NULL, NULL, load_done, j);
    g_task_set_task_data(t, j, NULL);
    g_task_run_in_thread(t, load_thread);
    g_object_unref(t);
}

static void on_open(GtkWidget *w, gpointer data) {
    (void)w; App *app = data;
    GtkWidget *d = gtk_file_chooser_dialog_new("Открыть трафик", GTK_WINDOW(app->win), GTK_FILE_CHOOSER_ACTION_OPEN,
                                               "_Отмена", GTK_RESPONSE_CANCEL, "_Открыть", GTK_RESPONSE_ACCEPT, NULL);
    GtkFileFilter *f = gtk_file_filter_new(); gtk_file_filter_set_name(f, "PCAP / PCAPNG / CSV");
    gtk_file_filter_add_pattern(f, "*.pcap"); gtk_file_filter_add_pattern(f, "*.pcapng"); gtk_file_filter_add_pattern(f, "*.cap"); gtk_file_filter_add_pattern(f, "*.csv");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(d), f);
    GtkFileFilter *all = gtk_file_filter_new(); gtk_file_filter_set_name(all, "Все файлы"); gtk_file_filter_add_pattern(all, "*");
    gtk_file_chooser_add_filter(GTK_FILE_CHOOSER(d), all);
    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) {
        char *p = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d)); gtk_widget_destroy(d); load_file(app, p); g_free(p);
    } else gtk_widget_destroy(d);
}

static void on_reload(GtkWidget *w, gpointer data) { (void)w; App *app = data; if (app->loaded && app->path[0]) load_file(app, app->path); }

static void on_drag_received(GtkWidget *w, GdkDragContext *ctx, gint x, gint y, GtkSelectionData *sel, guint info, guint time, gpointer data) {
    (void)w; (void)x; (void)y; (void)info;
    gchar **uris = gtk_selection_data_get_uris(sel);
    if (uris && uris[0]) { gchar *p = g_filename_from_uri(uris[0], NULL, NULL); if (p) { load_file(data, p); g_free(p); } }
    g_strfreev(uris); gtk_drag_finish(ctx, TRUE, FALSE, time);
}

/* ---------------- экспорт ---------------- */
static char *ask_save(App *app, const char *title, const char *name) {
    GtkWidget *d = gtk_file_chooser_dialog_new(title, GTK_WINDOW(app->win), GTK_FILE_CHOOSER_ACTION_SAVE,
                                               "_Отмена", GTK_RESPONSE_CANCEL, "_Сохранить", GTK_RESPONSE_ACCEPT, NULL);
    gtk_file_chooser_set_do_overwrite_confirmation(GTK_FILE_CHOOSER(d), TRUE);
    gtk_file_chooser_set_current_name(GTK_FILE_CHOOSER(d), name);
    char *r = NULL;
    if (gtk_dialog_run(GTK_DIALOG(d)) == GTK_RESPONSE_ACCEPT) r = gtk_file_chooser_get_filename(GTK_FILE_CHOOSER(d));
    gtk_widget_destroy(d); return r;
}
static void on_export(GtkWidget *w, gpointer data) {
    App *app = data; int kind = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(w), "kind"));
    if (!app->loaded || !app->an.ok) { show_error(app, "Сначала откройте файл и выполните анализ."); return; }
    char *p = ask_save(app, kind == 0 ? "Сохранить отчёт" : kind == 1 ? "Сохранить таблицу интервалов" : "Сохранить график",
                       kind == 0 ? "report.txt" : kind == 1 ? "intervals.csv" : "chart.png");
    if (!p) return;
    int ok = kind == 0 ? export_report(p, app->path, app->seconds, &app->ds, &app->p, &app->an)
           : kind == 1 ? export_intervals_csv(p, &app->ds, &app->an)
           : chart_save_png(p, &app->cv, 1600, 600);
    if (ok) set_status(app, "Сохранено"); else show_error(app, "Не удалось сохранить файл");
    g_free(p);
}

/* ---------------- график: мышь ---------------- */
static gboolean on_draw(GtkWidget *w, cairo_t *cr, gpointer data) {
    App *app = data; chart_draw(cr, &app->cv, gtk_widget_get_allocated_width(w), gtk_widget_get_allocated_height(w)); return FALSE;
}

static int inside_plot(App *app, double x, double y) {
    PlotRect P; chart_plot_rect(gtk_widget_get_allocated_width(app->draw), gtk_widget_get_allocated_height(app->draw), &P);
    return x >= P.l && x <= P.r && y >= P.t && y <= P.b;
}
static double px_idx(App *app, double x) {
    return chart_px_to_index(&app->cv, gtk_widget_get_allocated_width(app->draw), gtk_widget_get_allocated_height(app->draw), x);
}
static void clamp_view(App *app) {
    double n = (double)app->ds.count, span = app->cv.x1 - app->cv.x0;
    if (span > n) span = n;
    if (app->cv.x0 < 0) app->cv.x0 = 0;
    app->cv.x1 = app->cv.x0 + span;
    if (app->cv.x1 > n) { app->cv.x1 = n; app->cv.x0 = n - span; if (app->cv.x0 < 0) app->cv.x0 = 0; }
}

static gboolean on_button(GtkWidget *w, GdkEventButton *e, gpointer data) {
    (void)w; App *app = data; if (!app->loaded) return FALSE;
    if (e->type == GDK_BUTTON_PRESS) {
        if (e->button == 1 && inside_plot(app, e->x, e->y)) { app->drag = 1; app->cv.sel_on = 1; app->cv.sel_a = app->cv.sel_b = px_idx(app, e->x); }
        else if (e->button == 2 || e->button == 3) { app->drag = 2; app->pan_px = e->x; app->pan_x0 = app->cv.x0; app->pan_x1 = app->cv.x1; }
    } else if (e->type == GDK_2BUTTON_PRESS && e->button == 1) { app->drag = 0; app->cv.sel_on = 0; reset_zoom(app); }
    gtk_widget_queue_draw(app->draw); return TRUE;
}

static gboolean on_release(GtkWidget *w, GdkEventButton *e, gpointer data) {
    (void)w; (void)e; App *app = data;
    if (app->drag == 1 && app->cv.sel_on) {
        double a = floor(fmin(app->cv.sel_a, app->cv.sel_b)), b = floor(fmax(app->cv.sel_a, app->cv.sel_b));
        app->cv.sel_on = 0; app->drag = 0;
        if (a < 0) a = 0;
        if (b > (double)app->ds.count - 1) b = (double)app->ds.count - 1;
        if (b - a >= 1) {
            app->updating = 1;
            gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_first), (double)app->ds.records[(size_t)a].interval);
            gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_last), (double)app->ds.records[(size_t)b].interval);
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->rb_manual), TRUE);
            app->updating = 0;
            double x0 = app->cv.x0, x1 = app->cv.x1;
            refresh_all(app); app->cv.x0 = x0; app->cv.x1 = x1;
        }
    }
    app->drag = 0; gtk_widget_queue_draw(app->draw); return TRUE;
}

static gboolean on_motion(GtkWidget *w, GdkEventMotion *e, gpointer data) {
    (void)w; App *app = data; if (!app->loaded) return FALSE;
    if (app->drag == 2) {
        double pw = gtk_widget_get_allocated_width(app->draw) - 90.0, span = app->pan_x1 - app->pan_x0;
        double d = (e->x - app->pan_px) / pw * span;
        app->cv.x0 = app->pan_x0 - d; app->cv.x1 = app->pan_x1 - d; clamp_view(app);
    } else if (app->drag == 1) app->cv.sel_b = px_idx(app, e->x);
    int h = -1;
    if (inside_plot(app, e->x, e->y)) { double i = floor(px_idx(app, e->x)); if (i >= 0 && i < (double)app->ds.count) h = (int)i; }
    app->cv.hover = h;
    gtk_widget_queue_draw(app->draw); return TRUE;
}

static gboolean on_leave(GtkWidget *w, GdkEventCrossing *e, gpointer data) { (void)w; (void)e; App *app = data; app->cv.hover = -1; gtk_widget_queue_draw(app->draw); return FALSE; }

static gboolean on_scroll(GtkWidget *w, GdkEventScroll *e, gpointer data) {
    (void)w; App *app = data; if (!app->loaded) return FALSE;
    double f = e->direction == GDK_SCROLL_UP ? 0.8 : e->direction == GDK_SCROLL_DOWN ? 1.25 : 1.0;
    if (e->direction == GDK_SCROLL_SMOOTH) f = e->delta_y < 0 ? 0.8 : 1.25;
    double c = px_idx(app, e->x), span = (app->cv.x1 - app->cv.x0) * f;
    double minspan = fmin(5.0, (double)app->ds.count);
    if (span < minspan) span = minspan;
    double rel = (c - app->cv.x0) / (app->cv.x1 - app->cv.x0);
    app->cv.x0 = c - rel * span; app->cv.x1 = app->cv.x0 + span; clamp_view(app);
    gtk_widget_queue_draw(app->draw); return TRUE;
}

/* ---------------- таблицы ---------------- */
static void zoom_to(App *app, size_t first, size_t last) {
    double len = (double)(last - first + 1), pad = fmax(5.0, len * 0.3);
    app->cv.x0 = (double)first - pad; app->cv.x1 = (double)last + 1 + pad; clamp_view(app);
    gtk_widget_queue_draw(app->draw);
}
static void on_episode_selected(GtkTreeView *tv, gpointer data) {
    App *app = data; GtkTreePath *path = NULL; gtk_tree_view_get_cursor(tv, &path, NULL);
    if (!path) return;
    GtkTreeIter it; int idx;
    if (gtk_tree_model_get_iter(GTK_TREE_MODEL(app->st_ep), &it, path)) {
        gtk_tree_model_get(GTK_TREE_MODEL(app->st_ep), &it, 7, &idx, -1);
        if (app->an.ok && (size_t)idx < app->an.nseg) zoom_to(app, app->an.segments[idx].first, app->an.segments[idx].last);
    }
    gtk_tree_path_free(path);
}
static void on_interval_selected(GtkTreeView *tv, gpointer data) {
    App *app = data; GtkTreePath *path = NULL; gtk_tree_view_get_cursor(tv, &path, NULL);
    if (!path) return;
    GtkTreeIter it; int idx;
    if (gtk_tree_model_get_iter(GTK_TREE_MODEL(app->st_iv), &it, path)) {
        gtk_tree_model_get(GTK_TREE_MODEL(app->st_iv), &it, 9, &idx, -1);
        app->cv.hover = idx;
        if ((double)idx < app->cv.x0 || (double)idx >= app->cv.x1) { double span = app->cv.x1 - app->cv.x0; app->cv.x0 = idx - span / 2; app->cv.x1 = app->cv.x0 + span; clamp_view(app); }
        gtk_widget_queue_draw(app->draw);
    }
    gtk_tree_path_free(path);
}

static GtkWidget *make_tree(GtkListStore *st, const char **titles, int n, int markup_col0) {
    GtkWidget *tv = gtk_tree_view_new_with_model(GTK_TREE_MODEL(st));
    for (int i = 0; i < n; i++) {
        GtkCellRenderer *r = gtk_cell_renderer_text_new();
        GtkTreeViewColumn *c = gtk_tree_view_column_new_with_attributes(titles[i], r, (i == 0 && markup_col0) ? "markup" : "text", i, NULL);
        gtk_tree_view_column_set_resizable(c, TRUE); gtk_tree_view_append_column(GTK_TREE_VIEW(tv), c);
    }
    gtk_tree_view_set_grid_lines(GTK_TREE_VIEW(tv), GTK_TREE_VIEW_GRID_LINES_HORIZONTAL);
    return tv;
}
static GtkWidget *scrolled(GtkWidget *child) {
    GtkWidget *s = gtk_scrolled_window_new(NULL, NULL); gtk_container_add(GTK_CONTAINER(s), child); return s;
}

/* ---------------- интерфейс ---------------- */
static GtkWidget *heading(const char *t) {
    char *m = g_markup_printf_escaped("<b>%s</b>", t);
    GtkWidget *l = gtk_label_new(NULL); gtk_label_set_markup(GTK_LABEL(l), m); g_free(m);
    gtk_widget_set_halign(l, GTK_ALIGN_START); gtk_widget_set_margin_top(l, 10); return l;
}
static GtkWidget *row(const char *label, GtkWidget *w) {
    GtkWidget *b = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *l = gtk_label_new(label); gtk_widget_set_halign(l, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(b), l, TRUE, TRUE, 0); gtk_box_pack_end(GTK_BOX(b), w, FALSE, FALSE, 0); return b;
}
static GtkWidget *hint(const char *t) {
    char *m = g_markup_printf_escaped("<small>%s</small>", t);
    GtkWidget *l = gtk_label_new(NULL); gtk_label_set_markup(GTK_LABEL(l), m); g_free(m);
    gtk_label_set_line_wrap(GTK_LABEL(l), TRUE); gtk_label_set_xalign(GTK_LABEL(l), 0); gtk_label_set_max_width_chars(GTK_LABEL(l), 34);
    gtk_style_context_add_class(gtk_widget_get_style_context(l), "dim-label"); return l;
}
static GtkWidget *spin(double v, double lo, double hi, double step, int digits, App *app) {
    GtkWidget *s = gtk_spin_button_new_with_range(lo, hi, step);
    gtk_spin_button_set_digits(GTK_SPIN_BUTTON(s), digits); gtk_spin_button_set_value(GTK_SPIN_BUTTON(s), v);
    g_signal_connect(s, "value-changed", G_CALLBACK(on_param_changed), app); return s;
}

static void activate(GtkApplication *gapp, gpointer data) {
    App *app = data;
    GtkWidget *win = app->win = gtk_application_window_new(gapp);
    gtk_window_set_default_size(GTK_WINDOW(win), 1380, 840);
    gtk_window_set_title(GTK_WINDOW(win), "NetTraffic Analyzer");

    GtkCssProvider *css = gtk_css_provider_new();
    gtk_css_provider_load_from_data(css, "textview { font-family: monospace; font-size: 10pt; } .summary { padding: 10px 14px; background: #f4f6f9; border-bottom: 1px solid #d5dae1; }"
                                         " .side { padding: 4px 14px 14px 14px; }", -1, NULL);
    gtk_style_context_add_provider_for_screen(gdk_screen_get_default(), GTK_STYLE_PROVIDER(css), GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);

    GtkWidget *hb = app->header = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(hb), TRUE); gtk_header_bar_set_title(GTK_HEADER_BAR(hb), "NetTraffic Analyzer");
    GtkWidget *bopen = gtk_button_new_with_label("Открыть…"); g_signal_connect(bopen, "clicked", G_CALLBACK(on_open), app);
    gtk_style_context_add_class(gtk_widget_get_style_context(bopen), "suggested-action");
    gtk_header_bar_pack_start(GTK_HEADER_BAR(hb), bopen);
    GtkWidget *mb = gtk_menu_button_new(); gtk_button_set_label(GTK_BUTTON(mb), "Экспорт ▾");
    GtkWidget *menu = gtk_menu_new();
    const char *names[3] = {"Отчёт (TXT)…", "Таблица интервалов (CSV)…", "График (PNG)…"};
    for (int i = 0; i < 3; i++) { GtkWidget *mi = gtk_menu_item_new_with_label(names[i]); g_object_set_data(G_OBJECT(mi), "kind", GINT_TO_POINTER(i));
        g_signal_connect(mi, "activate", G_CALLBACK(on_export), app); gtk_menu_shell_append(GTK_MENU_SHELL(menu), mi); }
    gtk_widget_show_all(menu); gtk_menu_button_set_popup(GTK_MENU_BUTTON(mb), menu);
    gtk_header_bar_pack_start(GTK_HEADER_BAR(hb), mb);
    app->spinner = gtk_spinner_new(); gtk_header_bar_pack_end(GTK_HEADER_BAR(hb), app->spinner); gtk_widget_set_no_show_all(app->spinner, TRUE);
    gtk_window_set_titlebar(GTK_WINDOW(win), hb);

    /* левая панель */
    GtkWidget *side = gtk_box_new(GTK_ORIENTATION_VERTICAL, 6); gtk_style_context_add_class(gtk_widget_get_style_context(side), "side");
    gtk_box_pack_start(GTK_BOX(side), heading("Данные"), FALSE, FALSE, 0);
    app->spin_sec = gtk_spin_button_new_with_range(1, 3600, 1); gtk_spin_button_set_value(GTK_SPIN_BUTTON(app->spin_sec), 1);
    gtk_widget_set_tooltip_text(app->spin_sec, "Для PCAP: на какие отрезки времени делить запись. Для длинных записей берите 5–10 с.");
    gtk_box_pack_start(GTK_BOX(side), row("Длина интервала, с", app->spin_sec), FALSE, FALSE, 0);
    app->btn_reload = gtk_button_new_with_label("Переcчитать с новым интервалом"); g_signal_connect(app->btn_reload, "clicked", G_CALLBACK(on_reload), app);
    gtk_box_pack_start(GTK_BOX(side), app->btn_reload, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(side), heading("Поиск всплесков"), FALSE, FALSE, 0);
    app->combo_method = gtk_combo_box_text_new();
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->combo_method), "Пороговый (среднее + k·σ)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->combo_method), "Z-score");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->combo_method), "IQR (межквартильный размах)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->combo_method), "EWMA (скользящее среднее)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->combo_method), "CUSUM (определение разладки)");
    gtk_combo_box_text_append_text(GTK_COMBO_BOX_TEXT(app->combo_method), "MAD (модифицированный Z-score)");
    gtk_combo_box_set_active(GTK_COMBO_BOX(app->combo_method), 3);
    g_signal_connect(app->combo_method, "changed", G_CALLBACK(on_param_changed), app);
    gtk_box_pack_start(GTK_BOX(side), app->combo_method, FALSE, FALSE, 0);
    app->spin_factor = spin(2.0, 0.5, 10, 0.5, 1, app); app->row_factor = row("Множитель k", app->spin_factor);
    app->spin_alpha = spin(0.3, 0.05, 1.0, 0.05, 2, app); app->row_alpha = row("Сглаживание α", app->spin_alpha);
    app->spin_mult = spin(3.0, 1.5, 10, 0.5, 1, app); app->row_mult = row("Множитель порога", app->spin_mult);
    gtk_widget_set_tooltip_text(app->spin_alpha, "Чем больше α, тем быстрее уровень следует за трафиком.");
    gtk_widget_set_tooltip_text(app->spin_mult, "Порог = уровень + множитель × разброс.");
    gtk_box_pack_start(GTK_BOX(side), app->row_factor, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), app->row_alpha, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), app->row_mult, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), hint("Классификация flood (UDP/ICMP/SYN) выполняется всегда и не зависит от выбранного метода."), FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(side), heading("Нормальный трафик (база)"), FALSE, FALSE, 0);
    app->rb_auto = gtk_radio_button_new_with_label(NULL, "Подобрать автоматически");
    app->rb_all = gtk_radio_button_new_with_label_from_widget(GTK_RADIO_BUTTON(app->rb_auto), "Весь файл");
    app->rb_manual = gtk_radio_button_new_with_label_from_widget(GTK_RADIO_BUTTON(app->rb_auto), "Диапазон интервалов:");
    gtk_widget_set_tooltip_text(app->rb_auto, "Берётся самый спокойный участок.");
    gtk_widget_set_tooltip_text(app->rb_all, "Подходит, только если атака - малая часть записи.");
    app->spin_first = gtk_spin_button_new_with_range(1, 1000000, 1); app->spin_last = gtk_spin_button_new_with_range(1, 1000000, 1);
    g_signal_connect(app->spin_first, "value-changed", G_CALLBACK(on_param_changed), app);
    g_signal_connect(app->spin_last, "value-changed", G_CALLBACK(on_param_changed), app);
    g_signal_connect(app->rb_auto, "toggled", G_CALLBACK(on_radio_toggled), app);
    g_signal_connect(app->rb_all, "toggled", G_CALLBACK(on_radio_toggled), app);
    g_signal_connect(app->rb_manual, "toggled", G_CALLBACK(on_radio_toggled), app);
    gtk_box_pack_start(GTK_BOX(side), app->rb_auto, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), app->rb_all, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), app->rb_manual, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), row("с", app->spin_first), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), row("по", app->spin_last), FALSE, FALSE, 0);
    app->lbl_base = gtk_label_new(""); gtk_widget_set_halign(app->lbl_base, GTK_ALIGN_START);
    gtk_box_pack_start(GTK_BOX(side), app->lbl_base, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(side), hint("Можно выделить нормальный участок на графике, потянув мышью."), FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(side), heading("Вид"), FALSE, FALSE, 0);
    app->chk_log = gtk_check_button_new_with_label("Логарифмическая шкала"); gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->chk_log), TRUE);
    app->chk_proto = gtk_check_button_new_with_label("Линии UDP / ICMP / SYN");
    g_signal_connect(app->chk_log, "toggled", G_CALLBACK(on_param_changed), app); g_signal_connect(app->chk_proto, "toggled", G_CALLBACK(on_param_changed), app);
    gtk_box_pack_start(GTK_BOX(side), app->chk_log, FALSE, FALSE, 0); gtk_box_pack_start(GTK_BOX(side), app->chk_proto, FALSE, FALSE, 0);
    GtkWidget *bz = gtk_button_new_with_label("Показать весь график"); g_signal_connect(bz, "clicked", G_CALLBACK(on_reset_zoom), app);
    gtk_box_pack_start(GTK_BOX(side), bz, FALSE, FALSE, 4);
    GtkWidget *side_s = gtk_scrolled_window_new(NULL, NULL); gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(side_s), GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_container_add(GTK_CONTAINER(side_s), side); gtk_widget_set_size_request(side_s, 290, -1);

    /* правая часть */
    app->summary = gtk_label_new(NULL); gtk_label_set_line_wrap(GTK_LABEL(app->summary), TRUE); gtk_label_set_xalign(GTK_LABEL(app->summary), 0);
    gtk_label_set_selectable(GTK_LABEL(app->summary), TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->summary), "summary");
    app->draw = gtk_drawing_area_new(); gtk_widget_set_size_request(app->draw, 400, 300);
    gtk_widget_add_events(app->draw, GDK_BUTTON_PRESS_MASK | GDK_BUTTON_RELEASE_MASK | GDK_POINTER_MOTION_MASK | GDK_SCROLL_MASK | GDK_SMOOTH_SCROLL_MASK | GDK_LEAVE_NOTIFY_MASK);
    g_signal_connect(app->draw, "draw", G_CALLBACK(on_draw), app);
    g_signal_connect(app->draw, "button-press-event", G_CALLBACK(on_button), app);
    g_signal_connect(app->draw, "button-release-event", G_CALLBACK(on_release), app);
    g_signal_connect(app->draw, "motion-notify-event", G_CALLBACK(on_motion), app);
    g_signal_connect(app->draw, "scroll-event", G_CALLBACK(on_scroll), app);
    g_signal_connect(app->draw, "leave-notify-event", G_CALLBACK(on_leave), app);

    app->st_ep = gtk_list_store_new(8, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_INT);
    const char *t_ep[7] = {"Тип", "Начало", "Конец", "Длительность", "Пик, пак./инт.", "Среднее", "Признаки классификации"};
    app->tree_ep = make_tree(app->st_ep, t_ep, 7, 1);
    g_signal_connect(app->tree_ep, "cursor-changed", G_CALLBACK(on_episode_selected), app);
    app->st_iv = gtk_list_store_new(10, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_STRING, G_TYPE_INT);
    const char *t_iv[9] = {"Интервал", "Пакеты", "UDP", "ICMP", "SYN", "Ср. пакет, Б", "Источников", "Всплеск", "Метка"};
    app->tree_iv = make_tree(app->st_iv, t_iv, 9, 0);
    g_signal_connect(app->tree_iv, "cursor-changed", G_CALLBACK(on_interval_selected), app);
    app->txt_stats = gtk_text_view_new(); gtk_text_view_set_editable(GTK_TEXT_VIEW(app->txt_stats), FALSE);
    gtk_text_view_set_left_margin(GTK_TEXT_VIEW(app->txt_stats), 10);
    GtkWidget *nb = gtk_notebook_new();
    gtk_notebook_append_page(GTK_NOTEBOOK(nb), scrolled(app->tree_ep), gtk_label_new("Эпизоды"));
    gtk_notebook_append_page(GTK_NOTEBOOK(nb), scrolled(app->tree_iv), gtk_label_new("Интервалы"));
    gtk_notebook_append_page(GTK_NOTEBOOK(nb), scrolled(app->txt_stats), gtk_label_new("Статистика"));
    GtkWidget *pan = gtk_paned_new(GTK_ORIENTATION_VERTICAL);
    gtk_paned_pack1(GTK_PANED(pan), app->draw, TRUE, FALSE); gtk_paned_pack2(GTK_PANED(pan), nb, FALSE, FALSE);
    gtk_paned_set_position(GTK_PANED(pan), 480);
    app->status = gtk_label_new("Откройте файл PCAP или CSV, либо перетащите его в окно."); gtk_label_set_xalign(GTK_LABEL(app->status), 0);
    gtk_widget_set_margin_start(app->status, 10); gtk_widget_set_margin_top(app->status, 3); gtk_widget_set_margin_bottom(app->status, 3);
    gtk_label_set_ellipsize(GTK_LABEL(app->status), PANGO_ELLIPSIZE_END);
    GtkWidget *right = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_box_pack_start(GTK_BOX(right), app->summary, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(right), pan, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(right), gtk_separator_new(GTK_ORIENTATION_HORIZONTAL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(right), app->status, FALSE, FALSE, 0);

    GtkWidget *main = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_box_pack_start(GTK_BOX(main), side_s, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(main), gtk_separator_new(GTK_ORIENTATION_VERTICAL), FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(main), right, TRUE, TRUE, 0);
    gtk_container_add(GTK_CONTAINER(win), main);

    gtk_drag_dest_set(win, GTK_DEST_DEFAULT_ALL, NULL, 0, GDK_ACTION_COPY); gtk_drag_dest_add_uri_targets(win);
    g_signal_connect(win, "drag-data-received", G_CALLBACK(on_drag_received), app);

    app->cv.x0 = 0; app->cv.x1 = 1;
    gtk_widget_show_all(win);
    update_method_rows(app);
    gtk_widget_hide(app->spinner);
    refresh_all(app);
    const char *file = g_object_get_data(G_OBJECT(gapp), "startup-file");
    if (file) load_file(app, file);
}

int gui_run(int argc, char **argv, const char *file) {
    static App app;
    memset(&app, 0, sizeof app);
    dataset_init(&app.ds); analysis_params_default(&app.p);
    GtkApplication *ga = gtk_application_new("local.nettraffic.analyzer", G_APPLICATION_NON_UNIQUE);
    if (file) g_object_set_data_full(G_OBJECT(ga), "startup-file", g_strdup(file), g_free);
    g_signal_connect(ga, "activate", G_CALLBACK(activate), &app);
    int rc = g_application_run(G_APPLICATION(ga), 1, argv); (void)argc;
    g_object_unref(ga); analysis_free(&app.an); dataset_free(&app.ds);
    return rc;
}
