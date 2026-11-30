#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
JAR="${GSON_JAR:-/usr/share/java/gson.jar}"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
javac -encoding UTF-8 -cp "$JAR" -d "$OUT" "$ROOT/java/desktop/Backend.java" "$ROOT/tests/java/BackendSmoke.java"
java -cp "$OUT:$JAR" BackendSmoke "$ROOT"
