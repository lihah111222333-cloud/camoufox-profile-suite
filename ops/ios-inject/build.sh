#!/bin/bash
# 编译注入用 dylib（iOS arm64）
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
clang -arch arm64 -miphoneos-version-min=14.0 -isysroot "$SDK" \
      -dynamiclib -fobjc-arc -O2 \
      -framework Foundation -framework DeviceCheck \
      -o "$DIR/ytprobe.dylib" "$DIR/ytprobe.m"
echo "built: $DIR/ytprobe.dylib"
file "$DIR/ytprobe.dylib"
