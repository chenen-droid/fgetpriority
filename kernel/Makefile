# NOTE: unity build. single unit.

obj-$(CONFIG_FGETPRIORITY) += fgetpriority.o
fgetpriority-y := main.o

# Bake the module versionCode into the ko so userspace can tell which kernel
# module is actually loaded (an old ko left loaded across an update otherwise
# looks identical).  Custom builds without module.prop fall back to 0/unknown.
FGP_VERSION_CODE := $(shell v=$$(sed -n 's/^versionCode=//p' "$(dir $(abspath $(lastword $(MAKEFILE_LIST))))../module/module.prop" 2>/dev/null | head -n1 | tr -d '\r '); printf '%s\n' "$$v" | grep -Eq '^[1-9][0-9]*$$' && printf '%s\n' "$$v" || echo 0)
ccflags-y += -DFGP_MODULE_VERSION_CODE=$(FGP_VERSION_CODE)

# CFLAGS_main.o += -Weverything
# CFLAGS_main.o += $(call cc-option, -Wno-unsafe-buffer-usage)

# warnings are warnings.
CFLAGS_REMOVE_main.o += -Werror

CFLAGS_main.o += -Wall
CFLAGS_main.o += $(call cc-option, -Wno-declaration-after-statement)
CFLAGS_main.o += $(call cc-option, -Wno-deprecated-octal-literals)
CFLAGS_main.o += $(call cc-option, -Wno-int-to-pointer-cast)
CFLAGS_main.o += $(call cc-option, -Wno-pointer-to-int-cast)
CFLAGS_main.o += $(call cc-option, -Wno-int-conversion)
CFLAGS_main.o += $(call cc-option, -Wno-unused-variable)
CFLAGS_main.o += $(call cc-option, -Wno-unused-function)
CFLAGS_main.o += $(call cc-option, -Wno-format)
CFLAGS_main.o += $(call cc-option, -Wno-c2x-extensions)

# enforce atleast gnu11
CFLAGS_main.o += $(call cc-option, -std=gnu11)
CFLAGS_main.o += $(call cc-option, -std=gnu17)
CFLAGS_main.o += $(call cc-option, -std=gnu23)
CFLAGS_main.o += $(call cc-option, -std=gnu2y)

ifeq ($(CONFIG_CC_OPTIMIZE_FOR_SIZE),y)
CFLAGS_REMOVE_main.o += -Oz
CFLAGS_REMOVE_main.o += -Os
CFLAGS_main.o += -O2
endif

CFLAGS_main.o += $(call cc-option, -Wframe-larger-than=1024)

CFLAGS_REMOVE_main.o += -fno-builtin

CFLAGS_main.o += -g0 -fno-unwind-tables -fno-asynchronous-unwind-tables -fomit-frame-pointer
CFLAGS_main.o += $(call cc-option, -momit-leaf-frame-pointer)

CFLAGS_REMOVE_main.o += $(CC_FLAGS_FTRACE)
CFLAGS_REMOVE_main.o += -pg

CFLAGS_REMOVE_main.o += -ftrivial-auto-var-init=pattern
CFLAGS_REMOVE_main.o += -ftrivial-auto-var-init=zero
CFLAGS_REMOVE_main.o += -enable-trivial-auto-var-init-zero-knowing-it-will-be-removed-from-clang

# if cflags can be macro'd, this will be called 'TRUST_ME'
CFLAGS_main.o += -fno-stack-protector -fno-stack-check
CFLAGS_REMOVE_main.o += -fsanitize=shadow-call-stack

# Emit BTI landing pads (and PAC-ret) so kernel callbacks into this module
# (notifier, genl doit, kprobe, kallsyms walk, inode getattr, raw hooks)
# never hit a Branch Target Exception on kernels with ARM64_BTI_KERNEL.
# Keep BTI enabled for every object linked into fgetpriority.ko, including
# kbuild's generated fgetpriority.mod.o: the linker intersects GNU property
# notes, so a PAC-only mod.o clears the BTI feature bit in the final ko.
FGP_BRANCH_PROTECTION := -mbranch-protection=pac-ret+bti
ccflags-y += $(FGP_BRANCH_PROTECTION)
CFLAGS_main.o += $(FGP_BRANCH_PROTECTION)
CFLAGS_fgetpriority.mod.o += $(FGP_BRANCH_PROTECTION)
