#!/usr/bin/env bash
# Fails if a source tree holds private paths, hosts or development notes.
#
#   dist/public-check.sh [dir]        default: the tree this script is in
#
# Extra patterns (one extended regex per line) can be kept outside the tree
# in the file named by UVSIGN_PUBLIC_CHECK_EXTRA.
set -euo pipefail

root=${1:-$(cd "$(dirname "$0")/.." && pwd)}
[[ -d "$root" ]] || { echo "usage: public-check.sh [dir]" >&2; exit 2; }
cd "$root"

# Anywhere in a file.
anywhere=(
  'research/' 'uvlabs' 'uvliq' 'uvarb' 'homenode' 'home box' 'ponytail' 'vibecod'
  '\bsolver' '\bCoW\b' 'cow\.fi' 'cow\.eth'
  '192\.168\.' '\b10\.77\.' '\b10\.78\.' '\b159\.195\.'
  '/home/'
  'owner go\b' 'Decision \(owner' 'per the owner' 'the owner (wants|decided|chose)'
  '\b(Opus|Sonnet|Fable|Haiku)\b'
)
# Only in comments and Markdown.
ids=('\b[RFMHI][0-9]+(-[A-Z][0-9]*)?\b' '\bL[0-9]+(-[A-Z][0-9]*)?\b')
words=(
  '\baudit\b' '\bauditor' '\brecheck' '\bPoC\b' '\bfindings?\b' '\bround [0-9#]'
  '\bfixed in\b' '\bwe decided\b' '\bowner'"'"'s machine\b'
)
# Phrases that look like markers but are not.
allowed='iana-time-zone-haiku|/home/you/|/home/a b/|L1 data|L2 sequencer|L2 feeds?|cargo audit|external audit|no audit|audited|RUSTSEC|S-1-5-'

if [[ -n "${UVSIGN_PUBLIC_CHECK_EXTRA:-}" ]]; then
  while IFS= read -r p; do [[ -n "$p" ]] && anywhere+=("$p"); done < "$UVSIGN_PUBLIC_CHECK_EXTRA"
fi

files=()
while IFS= read -r -d '' f; do files+=("$f"); done < <(
  find . \( -name .git -o -name target \) -prune -o -type f ! -path ./dist/public-check.sh -print0 | sort -z)

join() { local IFS='|'; echo "$*"; }
any_re=$(join "${anywhere[@]}")
ids_re=$(join "${ids[@]}")
words_re=$(join "${words[@]}")

# file:line:comment text
comments() {
  case "$1" in
    *.md) grep -IHn '' "$1" ;;
    *.rs) grep -IHnE '(^|[[:space:]])//' "$1" | sed -E 's#^([^:]*:[0-9]+:).*(^|[[:space:]])//#\1//#' ;;
    *.sh|*.ps1|*.yml|*.yaml|*.toml|*/.gitignore) grep -IHnE '(^|[[:space:]])#' "$1" | sed -E 's#^([^:]*:[0-9]+:).*(^|[[:space:]])\##\1\##' ;;
  esac
}

hits=$(
  for f in "${files[@]}"; do
    grep -IHnE -i "$any_re" "$f" 2>/dev/null | grep -vE "$allowed" || true
    comments "$f" 2>/dev/null | grep -E "$ids_re" || true
    comments "$f" 2>/dev/null | grep -iE "$words_re" || true
  done | grep -vE "$allowed" | sort -u || true
)

if [[ -n "$hits" ]]; then
  printf '%s\n' "$hits"
  echo "public-check: $(printf '%s\n' "$hits" | wc -l) private marker(s) found in $root" >&2
  exit 1
fi
echo "public-check: ${#files[@]} files clean"
