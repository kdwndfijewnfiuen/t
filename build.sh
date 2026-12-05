#!/bin/bash
set -e
SDK=$(xcrun --sdk iphoneos --show-sdk-path)
clang -arch arm64 -isysroot "$SDK" -miphoneos-version-min=13.0 \
  -dynamiclib -O2 -framework Foundation \
  -install_name /Library/MobileSubstrate/DynamicLibraries/AppGuardBypass.dylib \
  -o AppGuardBypass.dylib \
  AppGuardBypass.m fishhook.c
echo OK AppGuardBypass.dylib
ls -la AppGuardBypass.dylib
