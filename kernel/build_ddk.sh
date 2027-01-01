#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

export DDK_ROOT=/opt/ddk
export CROSS_COMPILE=aarch64-linux-gnu-
export ARCH=arm64
export LLVM=1
export LLVM_IAS=1

MODULE_DIR=$PWD/../module
export KO_INSTALL_DIR=$MODULE_DIR/ko
rm -rf -- "$KO_INSTALL_DIR"
mkdir -p "$KO_INSTALL_DIR"

ORIGINAL_PATH=$PATH

KMI_CLANG=(
    android12-5.10:clang-r416183b
    android13-5.10:clang-r450784e
    android13-5.15:clang-r450784e
    android14-5.15:clang-r487747c
    android14-6.1:clang-r487747c
    android15-6.6:clang-r510928
    android16-6.12:clang-r536225
    android17-6.18:clang-r596125
)

for pair in "${KMI_CLANG[@]}"
do
    export KMI=${pair%:*}
    export KDIR=$DDK_ROOT/kdir/$KMI
    export CLANG_PATH=$DDK_ROOT/clang/${pair#*:}/bin
    export PATH=$CLANG_PATH:$ORIGINAL_PATH

    make -f Makefile.ddk clean
    make -f Makefile.ddk modules
    llvm-strip -d fgetpriority.ko
    cp fgetpriority.ko "${KO_INSTALL_DIR}/${KMI}_arm64_fgetpriority.ko"
    make -f Makefile.ddk clean
done

# This script only builds the prebuilt ko files. A complete installable zip
# needs bin/fgp-sync and the module scripts from the matching official Release
# (same commit/version); copy these ko files into that package instead.
echo "Built ko files in $KO_INSTALL_DIR"
