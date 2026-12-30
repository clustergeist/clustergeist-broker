SBCL ?= sbcl
LOAD = $(SBCL) --no-sysinit --no-userinit --non-interactive --load load.lisp
BROKER = $(LOAD) --eval '(asdf:load-system :clustergeist-broker)'
SOURCES = Makefile load.lisp clustergeist-broker.asd $(wildcard broker/*.lisp)
PROGRAMS = build/clustergeist-broker build/clustergeist-brokerctl

.PHONY: all test check check-broker check-package benchmark clean
all: $(PROGRAMS)

build/clustergeist-broker: $(SOURCES)
	mkdir -p build
	$(BROKER) --eval '(sb-ext:save-lisp-and-die "$@" :executable t :save-runtime-options t :toplevel (function clustergeist-broker::broker-main))'

build/clustergeist-brokerctl: build/clustergeist-broker
	$(BROKER) --eval '(sb-ext:save-lisp-and-die "$@" :executable t :save-runtime-options t :toplevel (function clustergeist-broker::brokerctl-main))'

test:
	$(LOAD) --eval '(asdf:test-system :clustergeist-broker)'

check: test check-broker check-package

check-broker:
	$(SBCL) --script tests/broker-daemon.lisp

check-package: all
	$(SBCL) --script tests/broker-systemd.lisp

benchmark:
	BROKER_BENCHMARK=1 $(SBCL) --script tests/broker-daemon.lisp
	sh tests/benchmark-filter.sh

clean:
	rm -f $(PROGRAMS)
