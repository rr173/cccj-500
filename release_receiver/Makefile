# Build against the in-tree libarchive produced in ../.la-build by
# default; override with LA_PREFIX=/installed/prefix and LA_INC=...
LA_PREFIX ?= $(abspath ../.la-build)
LA_INC    ?= $(abspath ../libarchive)

CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra -Wno-unused-parameter -pthread
CPPFLAGS += -I. -I$(LA_INC) -I$(LA_PREFIX)
LDFLAGS  += -L$(LA_PREFIX)/.libs
LDLIBS    += -larchive -lpthread

CORE_OBJS = release_receiver.o rr_sha256.o

all: librr.a rrtool rr_tests

librr.a: $(CORE_OBJS)
	$(AR) rcs $@ $^

rrtool: rrtool.o librr.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ rrtool.o librr.a $(LDLIBS)

rr_tests: tests/rr_tests.o librr.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/rr_tests.o librr.a $(LDLIBS)

%.o: %.c release_receiver.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

tests/%.o: tests/%.c release_receiver.h
	$(CC) $(CFLAGS) -Wno-format-truncation $(CPPFLAGS) -c -o $@ $<

FIXTURES ?= /tmp/rr-fixtures

check: rr_tests
	python3 -I tests/make_fixtures.py "$(FIXTURES)" >/dev/null
	RR_FIXTURES="$(FIXTURES)" \
	LD_LIBRARY_PATH=$(LA_PREFIX)/.libs ./rr_tests

clean:
	rm -f *.o tests/*.o librr.a rrtool rr_tests

.PHONY: all check clean
