# Build against the in-tree libarchive produced in ../.la-build by
# default; override with LA_PREFIX=/installed/prefix and LA_INC=...
LA_PREFIX ?= $(abspath ../.la-build)
LA_INC    ?= $(abspath ../libarchive)

CC      ?= cc
CFLAGS  ?= -O2 -g -Wall -Wextra -Wno-unused-parameter -pthread
CPPFLAGS += -I. -I$(LA_INC) -I$(LA_PREFIX)
LDFLAGS  += -L$(LA_PREFIX)/.libs
LDLIBS    += -larchive -lpthread

CORE_OBJS = release_receiver.o rr_sha256.o release_gateway.o

all: librr.a rrtool rrgateway rr_tests rr_channels_tests rr_sub_tests \
	rr_gateway_tests

librr.a: $(CORE_OBJS)
	$(AR) rcs $@ $^

rrtool: rrtool.o librr.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ rrtool.o librr.a $(LDLIBS)

rrgateway: rrgateway.o librr.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ rrgateway.o librr.a $(LDLIBS)

rr_tests: tests/rr_tests.o librr.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/rr_tests.o librr.a $(LDLIBS)

rr_channels_tests: tests/rr_channels_tests.o librr.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/rr_channels_tests.o librr.a $(LDLIBS)

rr_sub_tests: tests/rr_sub_tests.o librr.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/rr_sub_tests.o librr.a $(LDLIBS)

rr_gateway_tests: tests/rr_gateway_tests.o librr.a
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ tests/rr_gateway_tests.o librr.a $(LDLIBS)

%.o: %.c release_receiver.h
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

tests/%.o: tests/%.c release_receiver.h
	$(CC) $(CFLAGS) -Wno-format-truncation $(CPPFLAGS) -c -o $@ $<

FIXTURES ?= /tmp/rr-fixtures

check: rr_tests rr_channels_tests rr_sub_tests rr_gateway_tests rrtool rrgateway
	python3 -I tests/make_fixtures.py "$(FIXTURES)" >/dev/null
	RR_FIXTURES="$(FIXTURES)" \
	LD_LIBRARY_PATH=$(LA_PREFIX)/.libs ./rr_tests
	RR_FIXTURES="$(FIXTURES)" \
	LD_LIBRARY_PATH=$(LA_PREFIX)/.libs ./rr_channels_tests
	RR_FIXTURES="$(FIXTURES)" \
	LD_LIBRARY_PATH=$(LA_PREFIX)/.libs ./rr_sub_tests
	RR_FIXTURES="$(FIXTURES)" \
	LD_LIBRARY_PATH=$(LA_PREFIX)/.libs ./rr_gateway_tests
	python3 -I tests/test_resilience.py
	python3 -I tests/test_gateway_cutover.py

clean:
	rm -f *.o tests/*.o librr.a rrtool rrgateway rr_tests \
	rr_channels_tests rr_sub_tests rr_gateway_tests

.PHONY: all check clean
