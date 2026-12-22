CC ?= gcc
CFLAGS ?= -O2 -Wall -Wextra
PYTHON ?= python3

.PHONY: all test clean

all: sf_vfio_sweep

sf_vfio_sweep: tools/sf_vfio_sweep.c
	$(CC) $(CFLAGS) -o $@ $<

test: sf_vfio_sweep
	./sf_vfio_sweep --selftest
	@set -e; for script in tools/*.sh; do bash -n "$$script"; done
	$(PYTHON) -B -m unittest discover -s tests

clean:
	rm -f sf_vfio_sweep
