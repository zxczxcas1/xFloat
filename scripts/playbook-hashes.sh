#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
out=rust/agent/src/playbooks/history.txt

# На маке есть shasum, на Fedora — sha256sum. Скрипт звал только первый и
# на второй машине падал посреди работы, оставляя файл обрезанным.
if command -v shasum >/dev/null 2>&1; then
  sha() { shasum -a 256; }
elif command -v sha256sum >/dev/null 2>&1; then
  sha() { sha256sum; }
else
  echo "нужен shasum или sha256sum" >&2; exit 1
fi
{
  echo "# id sha256 — версии встроенных рецептов, разложенные нами."
  echo "# Пересобрать: scripts/playbook-hashes.sh"
  for f in rust/agent/src/playbooks/*.yml; do
    id=$(basename "$f" .yml)
    {
      sha < "$f" | cut -d' ' -f1
      for c in $(git log --format=%H -- "$f"); do
        git show "$c:$f" 2>/dev/null | sha | cut -d' ' -f1
      done
    } | sort -u | while read -r h; do echo "$id $h"; done
  done
} > "$out"
echo "$out: $(grep -c ' ' "$out") версий"
