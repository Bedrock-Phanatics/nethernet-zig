#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."

mode="${1:-}"
shift || true
step="${NETHERNET_DIAGNOSTICS_STEP:-stress}"
# TSan cannot map its shadow memory under the address randomization of recent kernels.
norandom="setarch $(uname -m) -R"
case "$mode" in
  tsan|zig-tsan)
    $norandom zig build "$step" -Doptimize=ReleaseSafe -Dsanitize-thread=true -- "$@"
    ;;
  valgrind)
    # Valgrind does not know AVX-512
    zig build stress-install -Doptimize=ReleaseSafe -Dcpu=baseline
    valgrind --error-exitcode=1 --leak-check=full \
      --show-leak-kinds=definite,indirect,possible \
      --errors-for-leak-kinds=definite,indirect zig-out/bin/transport-stress "$@"
    ;;
  perf)
    mkdir -p .deps
    zig build stress-install -Doptimize=ReleaseFast
    perf stat -e task-clock,context-switches,cpu-migrations zig-out/bin/transport-stress "$@"
    perf record -F 999 -g -o .deps/perf.data zig-out/bin/transport-stress "$@"
    report="perf report -i .deps/perf.data --stdio"
    $report --no-children -g none --sort comm 2>/dev/null | grep -v '^$' | head -30
    $report --no-children -g none --sort comm,dso 2>/dev/null | grep -v '^$' | head -50
    $report --no-children -g none --sort dso,symbol 2>/dev/null | grep -v '^$' | head -120
    $report --children -g none --sort symbol 2>/dev/null | grep -v '^$' | head -120
    ;;
  massif)
    mkdir -p .deps
    zig build stress-install -Doptimize=ReleaseSafe -Dcpu=baseline
    valgrind --tool=massif --massif-out-file=.deps/massif.out --depth=12 --threshold=0.5 \
      zig-out/bin/transport-stress "$@"
    ms_print --threshold=0.5 .deps/massif.out | grep -E '^ *[0-9]+ +[0-9,]+ +[0-9,]+|^[0-9.]+% |^([| ] ){0,4}->' | head -1500
    ;;
  *)
    echo "usage: tools/stress-diagnostics.sh tsan|valgrind|perf|massif [stress arguments...]" >&2
    exit 2
    ;;
esac
