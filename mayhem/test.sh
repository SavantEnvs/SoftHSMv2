#!/usr/bin/env bash
# mayhem/test.sh — runs SoftHSMv2's own cppunit suites (built by mayhem/build.sh with normal flags):
# crypto backend known-answer tests, object store, data/handle/session/slot managers and the full
# PKCS#11 API suite (p11test). Each runner must print cppunit's "OK (N tests)" line; the counts come
# from those lines, so a runner that produces no output counts as failed.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

B="$SRC/mayhem/build-tests/src/lib"
passed=0 failed=0
for t in crypto/test/cryptotest object_store/test/objstoretest data_mgr/test/datamgrtest \
         handle_mgr/test/handlemgrtest session_mgr/test/sessionmgrtest slot_mgr/test/slotmgrtest \
         test/p11test; do
  dir="$B/$(dirname "$t")" exe="$B/$t"
  if [ ! -x "$exe" ]; then echo "missing test runner $exe (build.sh bug)" >&2; failed=$((failed + 1)); continue; fi
  log=$(mktemp)
  # p11test reads ./softhsm2.conf and keeps tokens in ./tokens of its build dir.
  mkdir -p "$dir/tokens"
  (cd "$dir" && "$exe") >"$log" 2>&1
  rc=$?
  ok=$(grep -aoE '^OK \(([0-9]+) tests?\)' "$log" | grep -oE '[0-9]+' | tail -1)
  run=$(grep -aoE '^Run: *[0-9]+' "$log" | grep -oE '[0-9]+' | tail -1)
  fails=$(grep -aoE 'Failures: *[0-9]+' "$log" | grep -oE '[0-9]+' | tail -1)
  errs=$(grep -aoE 'Errors: *[0-9]+' "$log" | grep -oE '[0-9]+' | tail -1)
  if [ "$rc" -eq 0 ] && [ -n "$ok" ] && [ "$ok" -gt 0 ]; then
    passed=$((passed + ok)); echo "PASS $t: $ok tests"
  elif [ -n "$run" ]; then
    bad=$(( ${fails:-0} + ${errs:-0} )); [ "$bad" -gt 0 ] || bad=1
    passed=$((passed + run - bad)); failed=$((failed + bad))
    echo "FAIL $t: $bad of $run failed"; tail -40 "$log"
  else
    failed=$((failed + 1)); echo "FAIL $t: no cppunit result (rc=$rc)"; tail -20 "$log"
  fi
  rm -f "$log"
done
emit_ctrf cppunit "$passed" "$failed"
