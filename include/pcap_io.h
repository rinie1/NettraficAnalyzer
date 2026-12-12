#ifndef PCAP_IO_H
#define PCAP_IO_H

#include <stddef.h>
#include "traffic.h"

/* Читает offline PCAP/PCAPNG с Ethernet-кадрами и агрегирует пакеты
   по интервалам interval_seconds. Результат заменяет содержимое dataset. */
int pcap_load(const char *path, unsigned int interval_seconds,
              TrafficDataset *dataset, char *error, size_t error_size);

#endif
