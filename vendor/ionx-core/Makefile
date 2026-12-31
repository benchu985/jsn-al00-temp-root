# ionx-core Makefile — builds with Termux clang (on-device) or Android NDK (cross).

PROJECT_ROOT := $(CURDIR)
BUILD := $(PROJECT_ROOT)/build
BIN := $(BUILD)/ionx-core
SRC := src/ionx_core.c
VERSION ?= 0.1.0

IS_TERMUX := $(findstring /data/data/com.termux/,$(HOME))
# Make imports environment variables PREFIX and HOME automatically on Termux.
PREFIX ?= /usr/local

# C compiler selection: respect user-supplied CC on command line / environment.
ifeq ($(origin CC),default)
  ifneq ($(IS_TERMUX),)
    CC := clang
  else
    NDK_HOST_TAG ?= linux-x86_64
    NDK_ROOT ?= $(if $(ANDROID_NDK_HOME),$(ANDROID_NDK_HOME),/opt/android-ndk)
    NDK_BIN := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(NDK_HOST_TAG)/bin
    ABI ?= arm64
    ifeq ($(ABI),arm64)
      CC := $(NDK_BIN)/aarch64-linux-android29-clang
    else
      CC := $(NDK_BIN)/armv7a-linux-androideabi29-clang
    endif
  endif
endif

STATIC ?= 0
CFLAGS ?= -O2 -Wall -Wextra -fPIE -pie
ifeq ($(STATIC),1)
  CFLAGS += -static
endif
CPPFLAGS += -DIONX_VERSION='"$(VERSION)"'

BINDIR := $(PREFIX)/bin
LIBEXEC_DIR := $(PREFIX)/libexec/ionx-core

# Runtime defaults baked into wrappers (override on command line if desired).
RUN_DIR ?= $(if $(IS_TERMUX),$(HOME)/.ionx-core,/data/local/ionx-core)
DEFAULT_SOCK ?= $(RUN_DIR)/sock
DEFAULT_LOG ?= $(RUN_DIR)/ionx.log
DEFAULT_HOME ?= $(if $(IS_TERMUX),$(HOME),/data/local/tmp)

.PHONY: all install uninstall clean check-tools info

all: $(BIN)

check-tools:
	@command -v $(firstword $(CC)) >/dev/null 2>&1 || { echo "Compiler not found: $(CC)" >&2; exit 1; }

$(BUILD):
	mkdir -p $@

$(BIN): $(SRC) | $(BUILD) check-tools
	$(CC) $(CFLAGS) $(CPPFLAGS) $(LDFLAGS) $(SRC) -o $@

# Helper to refuse overwriting foreign files unless FORCE_INSTALL=1 (then backs up).
# $(1) = target path, $(2) = marker expected in a file owned by us (for scripts)
define safe_overwrite_script
	@if [ -e "$(1)" ] && ! grep -q "$(2)" "$(1)" 2>/dev/null; then \
	    if [ "$(FORCE_INSTALL)" = "1" ]; then \
	        cp -p "$(1)" "$(1).pre-ionx-core.bak"; \
	        echo "Backed up existing $(1) -> $(1).pre-ionx-core.bak"; \
	    else \
	        echo "ERROR: refusing to overwrite existing $(1) (not an ionx-core file)." >&2; \
	        echo "Use FORCE_INSTALL=1 to overwrite (a .pre-ionx-core.bak backup will be made)." >&2; \
	        exit 1; \
	    fi; \
	fi
endef

# Safe symlink helper: $(1) = symlink path, $(2) = link target
define safe_symlink
	@if [ -e "$(1)" ] || [ -L "$(1)" ]; then \
	    cur=$$(readlink "$(1)" 2>/dev/null || echo ""); \
	    if [ "$$cur" != "$(2)" ]; then \
	        if [ "$(FORCE_INSTALL)" = "1" ]; then \
	            mv -f "$(1)" "$(1).pre-ionx-core.bak"; \
	            echo "Backed up existing $(1) -> $(1).pre-ionx-core.bak"; \
	        else \
	            echo "ERROR: refusing to overwrite existing $(1) (points to '$$cur', not '$(2)')." >&2; \
	            echo "Use FORCE_INSTALL=1 to overwrite (a .pre-ionx-core.bak backup will be made)." >&2; \
	            exit 1; \
	        fi; \
	    fi; \
	fi
	ln -sfn "$(2)" "$(1)"
endef

install: $(BIN)
	mkdir -p "$(DESTDIR)$(BINDIR)" "$(DESTDIR)$(LIBEXEC_DIR)"
	$(call safe_overwrite_script,$(DESTDIR)$(LIBEXEC_DIR)/ionx-core,IONX_SOCK)
	cp "$(BIN)" "$(DESTDIR)$(LIBEXEC_DIR)/.ionx-core.tmp"
	chmod 755 "$(DESTDIR)$(LIBEXEC_DIR)/.ionx-core.tmp"
	mv -f "$(DESTDIR)$(LIBEXEC_DIR)/.ionx-core.tmp" "$(DESTDIR)$(LIBEXEC_DIR)/ionx-core"
	$(call safe_overwrite_script,$(DESTDIR)$(BINDIR)/ionx-core,ionx-core client wrapper)
	sed -e 's|@LIBEXEC_DIR@|$(LIBEXEC_DIR)|g' \
	    -e 's|@DEFAULT_SOCK@|$(DEFAULT_SOCK)|g' \
	    scripts/ionx-core-wrapper.in > "$(DESTDIR)$(BINDIR)/ionx-core"
	chmod 755 "$(DESTDIR)$(BINDIR)/ionx-core"
	$(call safe_symlink,$(DESTDIR)$(BINDIR)/ionx,ionx-core)
	sed -e 's|@LIBEXEC_DIR@|$(LIBEXEC_DIR)|g' \
	    -e 's|@DEFAULT_SOCK@|$(DEFAULT_SOCK)|g' \
	    -e 's|@DEFAULT_LOG@|$(DEFAULT_LOG)|g' \
	    -e 's|@DEFAULT_HOME@|$(DEFAULT_HOME)|g' \
	    scripts/ionx-corectl.in > "$(DESTDIR)$(BINDIR)/ionx-corectl"
	chmod 755 "$(DESTDIR)$(BINDIR)/ionx-corectl"
ifeq ($(INSTALL_SU),1)
	$(call safe_symlink,$(DESTDIR)$(BINDIR)/su,ionx-core)
endif
	@echo "Installed to $(DESTDIR)$(PREFIX):"
	@echo "  $(BINDIR)/ionx-core   (main wrapper)"
	@echo "  $(BINDIR)/ionx        -> ionx-core"
	@echo "  $(BINDIR)/ionx-corectl (start/stop/status)"
	@echo "Note: does NOT touch $(BINDIR)/su (owned by pkg/termux-tools) by default."
	@echo "      To enable a 'su' entry too, pass INSTALL_SU=1 (protected by backup check)."
	@echo "      Or in Termux simply add: alias su=ionx"
	@echo "Default socket: $(DEFAULT_SOCK) (access = socket access; no uid filter)"

uninstall:
	-rm -f "$(DESTDIR)$(BINDIR)/ionx-corectl"
	@if [ "$$(readlink "$(DESTDIR)$(BINDIR)/ionx" 2>/dev/null)" = "ionx-core" ]; then \
	    rm -f "$(DESTDIR)$(BINDIR)/ionx"; \
	fi
	@if [ "$$(readlink "$(DESTDIR)$(BINDIR)/su" 2>/dev/null)" = "ionx-core" ]; then \
	    rm -f "$(DESTDIR)$(BINDIR)/su"; \
	fi
	@if [ -f "$(DESTDIR)$(BINDIR)/ionx-core" ] && grep -q "ionx-core client wrapper" "$(DESTDIR)$(BINDIR)/ionx-core" 2>/dev/null; then \
	    rm -f "$(DESTDIR)$(BINDIR)/ionx-core"; \
	fi
	-rm -f "$(DESTDIR)$(LIBEXEC_DIR)/ionx-core"
	-rmdir "$(DESTDIR)$(LIBEXEC_DIR)" 2>/dev/null || true

clean:
	rm -rf "$(BUILD)"

info:
	@echo CC=$(CC)
	@echo PREFIX=$(PREFIX)
	@echo BINDIR=$(BINDIR)
	@echo LIBEXEC_DIR=$(LIBEXEC_DIR)
	@echo DEFAULT_SOCK=$(DEFAULT_SOCK)
