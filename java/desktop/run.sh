#!/usr/bin/env bash
set -euo pipefail
# Avoid inheriting incompatible Snap GTK libraries.
unset GTK_PATH GTK_MODULES GTK_EXE_PREFIX GTK_DATA_PREFIX GIO_MODULE_DIR GIO_EXTRA_MODULES LD_LIBRARY_PATH LD_PRELOAD
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIR="$ROOT/java/desktop"
JAR="${GSON_JAR:-/usr/share/java/gson.jar}"
if [[ ! -f "$JAR" ]]; then echo 'Install libgoogle-gson-java or set GSON_JAR to a local Gson jar.' >&2; exit 1; fi
mkdir -p "$ROOT/java/out/desktop"
javac -encoding UTF-8 -cp "$JAR" -d "$ROOT/java/out/desktop" "$DIR/Backend.java" "$DIR/PhishGuard.java"
exec java -cp "$ROOT/java/out/desktop:$JAR" PhishGuard "$ROOT"
