#!/usr/bin/env bash
# Run every TLA+ model here and check its verdict against the expected
# red/green oracle. Exits non-zero if any verdict does not match.
set -uo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")" || exit 1

# Runs are discovered, not listed: every top-level *.cfg here is a run of
# <module> expecting <verdict> (GREEN, no invariant violation, or RED, one
# is found), named on the cfg's own first line:
#     \* run-all: <Module>.tla <GREEN|RED>
# A cfg whose first line is not such a header is reported and fails the
# whole run; so is a header naming a module that does not exist.
#
# The cfg's name decides nothing, but it may not say otherwise: a name with
# a Green word (underscore-separated) needs a GREEN header, one with a Red
# word a RED header. A name that disagrees with its header fails the run.
#
# --list prints the discovered `cfg module verdict` rows and nothing else,
# and exits 2 when any cfg did not resolve, or has a name that disagrees
# with its header.

list_only=
[ "${1:-}" = "--list" ] && list_only=1

unresolved=0
RUNS=()
for cfg in *.cfg; do
  [ -f "$cfg" ] || continue
  mod='' ; want=''
  header=$(sed -n '1s/^\\\* run-all: \([^ ][^ ]*\) \([^ ][^ ]*\)[[:space:]]*$/\1 \2/p' "$cfg")
  if [ -n "$header" ]; then
    want=${header##* }
    mod=${header% *}
  fi
  case "$want" in
    GREEN|RED) ;;
    *) want='' ;;
  esac
  if [ -z "$mod" ] || [ -z "$want" ] || [ ! -f "$mod" ]; then
    echo "run-all: $cfg: its first line must be '\* run-all: <Module>.tla <GREEN|RED>', naming a module that exists" >&2
    unresolved=$((unresolved+1))
    continue
  fi
  named=''
  case "_${cfg%.cfg}_" in
    *_Green_*_Red_*|*_Red_*_Green_*) ;;
    *_Green_*) named=Green ;;
    *_Red_*)   named=Red ;;
  esac
  case "$named:$want" in
    Green:RED|Red:GREEN)
      echo "run-all: $cfg: its name says $named but its header says $want; rename it or correct the header" >&2
      unresolved=$((unresolved+1))
      continue
      ;;
  esac
  RUNS+=("$cfg $mod $want")
done

if [ "$unresolved" -gt 0 ]; then exit 2; fi
if [ "${#RUNS[@]}" -eq 0 ]; then
  echo "run-all: no *.cfg found" >&2
  exit 2
fi
if [ -n "$list_only" ]; then
  printf '%s\n' "${RUNS[@]}"
  exit 0
fi

# Fetch and verify the jar once, up front, so output below is just verdicts.
./tools/tlc --fetch-only >/dev/null

fails=0
for row in "${RUNS[@]}"; do
  read -r cfg mod want <<<"$row"
  out=$(./tools/tlc -config "$cfg" "$mod" 2>&1)
  if grep -q "No error has been found" <<<"$out"; then got=GREEN
  elif grep -qE "is violated|was violated|properties were violated|Deadlock reached" <<<"$out"; then got=RED
  else got=ERROR; fi
  if [ "$got" = "$want" ]; then
    printf "  ok   %-6s %-42s %s\n" "$got" "$cfg" "$mod"
  else
    printf "  FAIL want=%s got=%s  %-30s %s\n%s\n" "$want" "$got" "$cfg" "$mod" "$out"
    fails=$((fails+1))
  fi
done

echo "----"
if [ "$fails" -eq 0 ]; then
  echo "all ${#RUNS[@]} TLA+ runs matched their expected verdict"
else
  echo "$fails/${#RUNS[@]} MISMATCHED"
fi
exit "$((fails > 0))"
