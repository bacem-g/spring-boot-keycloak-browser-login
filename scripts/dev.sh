#!/usr/bin/env sh
set -eu

PROJECT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
cd "$PROJECT_DIR"

cleanup() {
  if [ -n "${APP_PID:-}" ] && kill -0 "$APP_PID" 2>/dev/null; then
    kill "$APP_PID"
  fi
}
trap cleanup INT TERM EXIT

signature() {
  find src/main/java src/main/resources pom.xml -type f ! -name '._*' -exec sh -c '
    for file do
      if stat -f "%m %N" "$file" >/dev/null 2>&1; then
        stat -f "%m %N" "$file"
      else
        stat -c "%Y %n" "$file"
      fi
    done
  ' sh {} + | sort
}

find . -name '._*' -type f -delete
./mvnw -q compile

./mvnw spring-boot:run &
APP_PID=$!

LAST_SIGNATURE="$(signature)"

while kill -0 "$APP_PID" 2>/dev/null; do
  sleep 1
  NEXT_SIGNATURE="$(signature)"
  if [ "$NEXT_SIGNATURE" != "$LAST_SIGNATURE" ]; then
    LAST_SIGNATURE="$NEXT_SIGNATURE"
    find . -name '._*' -type f -delete
    ./mvnw -q compile || true
  fi
done
