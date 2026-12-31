CC      ?= cc
CFLAGS  ?= -O2
CFLAGS  += -std=c11 -Wall -Wextra -Wpedantic -Wno-overlength-strings
BUILD   := build

SRCS    := src/main.c src/server.c src/room.c src/redirect.c src/tls.c src/proto.c src/sha1.c

# TLS (HTTPS) support via OpenSSL: auto-detected with pkg-config.
# Force with `make TLS=1`, or build the dependency-free binary with `make TLS=0`.
TLS     ?= $(shell pkg-config --exists openssl 2>/dev/null && echo 1 || echo 0)
ifeq ($(TLS),1)
  TLS_CFLAGS := -DPLOPP_TLS $(shell pkg-config --cflags openssl 2>/dev/null)
  TLS_LIBS   := $(shell pkg-config --libs openssl 2>/dev/null || echo -lssl -lcrypto)
endif
LIBSRCS := src/proto.c src/room.c src/sha1.c

.PHONY: all clean test test-unit test-js test-qr test-integration test-integration-tls test-e2e test-e2e-tls test-firefox test-webkit test-safari

all: plopp

$(BUILD):
	mkdir -p $(BUILD)

$(BUILD)/embed: tools/embed.c | $(BUILD)
	$(CC) -O2 -o $@ $<

# files served next to the page; web/<name>.<ext> becomes build/<name>_<ext>.h
ASSETS := sw.js e2e.js qr.js check.js manifest.webmanifest icon.svg icon.png
WEB_HEADERS := $(foreach f,index.html $(ASSETS),$(BUILD)/$(subst .,_,$(f)).h)
define EMBED
$(BUILD)/$(subst .,_,$(1)).h: web/$(1) $(BUILD)/embed
	$(BUILD)/embed $$< $(subst .,_,$(1)) > $$@
endef
$(foreach f,index.html $(ASSETS),$(eval $(call EMBED,$(f))))

plopp: $(SRCS) src/*.h $(WEB_HEADERS) $(BUILD)/tls-$(TLS)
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

test-integration: plopp
	python3 tests/test_integration.py ./plopp

test-integration-tls: plopp
	python3 tests/test_integration.py ./plopp --tls

test-e2e: plopp
	node tests/e2e.mjs ./plopp
	node tests/e2e_group.mjs ./plopp

test-e2e-tls: plopp
	node tests/e2e.mjs ./plopp --tls
	node tests/e2e_group.mjs ./plopp --tls

# Other browser engines; not part of `test`, see tests/engines.mjs for what they need
test-firefox test-webkit test-safari: plopp
	node tests/engines.mjs ./plopp $(@:test-%=%)
	$(if $(filter 1,$(TLS)),node tests/engines.mjs ./plopp $(@:test-%=%) --tls)

test: test-unit test-js test-qr test-integration test-e2e $(if $(filter 1,$(TLS)),test-integration-tls test-e2e-tls)

clean:
	rm -rf $(BUILD) plopp
