CC      ?= cc
CFLAGS  ?= -O2
CFLAGS  += -std=c11 -Wall -Wextra -Wpedantic -Wno-overlength-strings
BUILD   := build

SRCS    := src/main.c src/server.c src/room.c src/redirect.c src/tls.c src/proto.c src/sha1.c

# TLS (HTTPS) support via OpenSSL: auto-detected with pkg-config.
# Force with `make TLS=1`, or build the dependency-free binary with `make TLS=0`.
TLS     ?= $(shell pkg-config --exists openssl 2>/dev/null && echo 1 || echo 0)
ifeq ($(TLS),1)
  TLS_CFLAGS := -DEZX_TLS $(shell pkg-config --cflags openssl 2>/dev/null)
  TLS_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
endif
LIBSRCS := src/proto.c src/room.c src/sha1.c

.PHONY: all clean test test-unit test-js test-qr test-integration test-integration-tls test-e2e test-e2e-tls test-firefox test-webkit test-safari

all: ezxfer

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/embed: tools/embed.c | $(BUILD)
	$(CC) -O2 -o $@ $<

$(BUILD)/index_html.h: web/index.html $(BUILD)/embed
	$(BUILD)/embed $< index_html > $@

# the page's scripts, served as /<name>.js
SCRIPTS := sw e2e qr check
$(BUILD)/%_js.h: web/%.js $(BUILD)/embed
	$(BUILD)/embed $< $*_js > $@

ezxfer: $(SRCS) src/*.h $(BUILD)/index_html.h $(SCRIPTS:%=$(BUILD)/%_js.h) $(BUILD)/tls-$(TLS)
	$(CC) $(CFLAGS) $(TLS_CFLAGS) -I$(BUILD) -o $@ $(SRCS) $(LDFLAGS) $(TLS_LIBS)

# rebuild when switching between TLS=0 and TLS=1
$(BUILD)/tls-$(TLS): | $(BUILD)
	rm -f $(BUILD)/tls-*
	touch $@

$(BUILD)/test_unit: tests/test_unit.c $(LIBSRCS) src/*.h | $(BUILD)
	$(CC) -std=c11 -Wall -Wextra -g -fsanitize=address,undefined -Isrc -o $@ tests/test_unit.c $(LIBSRCS)

test-unit: $(BUILD)/test_unit
	$(BUILD)/test_unit

# web/e2e.js, web/qr.js and web/check.js
test-js:
	node --test tests/test_crypto.mjs tests/test_qr_js.mjs tests/test_check.mjs

# needs: pip install qrcode; (cd tests && npm install) for the jsQR decode check
test-qr:
	python3 tests/test_qr_reference.py tests/qrgen.cjs tests/qr_decode.cjs

test-integration: ezxfer
	python3 tests/test_integration.py ./ezxfer

test-integration-tls: ezxfer
	python3 tests/test_integration.py ./ezxfer --tls

test-e2e: ezxfer
	node tests/e2e.mjs ./ezxfer
	node tests/e2e_group.mjs ./ezxfer

test-e2e-tls: ezxfer
	node tests/e2e.mjs ./ezxfer --tls
	node tests/e2e_group.mjs ./ezxfer --tls

# Other browser engines; not part of `test`, see tests/engines.mjs for what they need
test-firefox test-webkit test-safari: ezxfer
	node tests/engines.mjs ./ezxfer $(@:test-%=%)
	$(if $(filter 1,$(TLS)),node tests/engines.mjs ./ezxfer $(@:test-%=%) --tls)

test: test-unit test-js test-qr test-integration test-e2e $(if $(filter 1,$(TLS)),test-integration-tls test-e2e-tls)

clean:
	rm -rf $(BUILD) ezxfer
