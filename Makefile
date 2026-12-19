CC = gcc
CFLAGS = -Wall -Wextra -Werror -O2
PROFILE_SRC = apparmor/confined_d
PROFILE_DST = /etc/apparmor.d/confined_d

.PHONY: all install-profile test clean

all: confined_d run_tests

confined_d: confined_d.c confine.c probes.c common.h confine.h probes.h
	$(CC) $(CFLAGS) -o $@ confined_d.c confine.c probes.c -lseccomp

run_tests: harness/run_tests.c probes.c probes.h
	$(CC) -Wall -Wextra -O2 -o $@ harness/run_tests.c probes.c

install-profile: $(PROFILE_SRC)
	cp $(PROFILE_SRC) $(PROFILE_DST)
	apparmor_parser -r -W $(PROFILE_DST)

test: all install-profile
	./run_tests

clean:
	rm -f confined_d run_tests
