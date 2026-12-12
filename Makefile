CC = gcc
CFLAGS = -std=gnu11 -Wall -Wextra -O2 -Iinclude $(shell pkg-config --cflags gtk+-3.0)
LDLIBS = -lm -lpcap $(shell pkg-config --libs gtk+-3.0)

SOURCES = $(wildcard src/*.c)
OBJECTS = $(SOURCES:.c=.o)
TARGET = nettraffic

.PHONY: all clean test
all: $(TARGET)

$(TARGET): $(OBJECTS)
	$(CC) $(OBJECTS) -o $@ $(LDLIBS)

src/%.o: src/%.c $(wildcard include/*.h)
	$(CC) $(CFLAGS) -c $< -o $@

clean:
	rm -f $(OBJECTS) $(TARGET)

test: $(TARGET)
	bash tests/regression.sh
