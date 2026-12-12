#ifndef CSV_IO_H
#define CSV_IO_H

#include "traffic.h"

int csv_load(const char *path, TrafficDataset *dataset, char *error, size_t error_size);

#endif
