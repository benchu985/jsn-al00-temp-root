# mali-root-termux — single-file static ARMv7 loader.
# Builds on a Linux host with Android NDK, OR directly inside Termux (clang).

PROJECT_ROOT := $(CURDIR)
BUILD := $(PROJECT_ROOT)/build
IONX_CORE_DIR ?= vendor/ionx-core
IONX_CORE_SRC := $(IONX_CORE_DIR)/src/ionx_core.c

IS_TERMUX := $(findstring /data/data/com.termux/,$(HOME))
ifneq ($(TERMUX_TOOLCHAIN),)
  IS_TERMUX := 1
endif

NDK_HOST_TAG ?= linux-x86_64
NDK_ROOT ?= $(if $(ANDROID_NDK_HOME),$(ANDROID_NDK_HOME),/opt/android-ndk)
NDK_BIN := $(NDK_ROOT)/toolchains/llvm/prebuilt/$(NDK_HOST_TAG)/bin

# Flags for 32-bit compilation (64-bit off_t is essential).
CFLAGS32_COMPILE := -O2 -D_FILE_OFFSET_BITS=64 -Wall -Wno-unused-variable -Wno-unused-but-set-variable -Wno-format -Wno-unused-function
DAEMON_SOCK := /data/local/tmp/.ionxsock

IONX_DAEMON := $(BUILD)/ionx_core_daemon
CHILD_OBJ := $(BUILD)/pte_child.o
MAIN_OBJ := $(BUILD)/main.o
EMBED_OBJ := $(BUILD)/embedded_ionx.o
TARGET_BIN := $(BUILD)/mali-root-termux

ifneq ($(IS_TERMUX),)
  # Termux native build: daemon built as aarch64 (runs as root on system bionic),
  # loader/child compiled for 32-bit armv7 via clang --target, linked via script.
  CC64 := clang
  CC32 := clang --target=armv7a-linux-androideabi24
  CFLAGS64_DAEMON := -O2 -fPIE -pie
  LINK32_CMD := $(PROJECT_ROOT)/scripts/link32-termux.sh
else
  CC64 ?= $(NDK_BIN)/aarch64-linux-android29-clang
  CC32 ?= $(NDK_BIN)/armv7a-linux-androideabi29-clang
  CFLAGS64_DAEMON := -O2 -fPIE -pie
  CFLAGS32_COMPILE += -static
  LINK32_CMD := $(CC32) -static -pthread -o $(TARGET_BIN)
endif

.PHONY: all clean info

all: $(TARGET_BIN)

$(BUILD):
	mkdir -p $@

$(IONX_CORE_SRC):
	git submodule update --init $(IONX_CORE_DIR)

$(IONX_DAEMON): $(IONX_CORE_SRC) | $(BUILD)
	$(CC64) $(CFLAGS64_DAEMON) -DIONX_DEFAULT_SOCK='"$(DAEMON_SOCK)"' $< -o $@

$(CHILD_OBJ): src/pte_child.c | $(BUILD)
	$(CC32) $(CFLAGS32_COMPILE) -Dmain=pte_child_main -c $< -o $@

$(MAIN_OBJ): src/main.c | $(BUILD)
	$(CC32) $(CFLAGS32_COMPILE) -c $< -o $@

$(EMBED_OBJ): src/embedded_ionx.S $(IONX_DAEMON) | $(BUILD)
	$(CC32) -c src/embedded_ionx.S -o $@

$(TARGET_BIN): $(MAIN_OBJ) $(CHILD_OBJ) $(EMBED_OBJ) $(PROJECT_ROOT)/scripts/link32-termux.sh
	$(LINK32_CMD) $(MAIN_OBJ) $(CHILD_OBJ) $(EMBED_OBJ)
	@echo "Built single-file binary: $@"
	@ls -l $@

clean:
	rm -rf $(BUILD)

info:
	@echo IS_TERMUX=$(IS_TERMUX)
	@echo CC32=$(CC32)
	@echo CC64=$(CC64)
