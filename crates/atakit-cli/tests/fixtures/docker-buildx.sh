#!/bin/sh
root=${0%/*}
printf '%s\n' "$*" >> "$root/calls"
if [ -f "$root/no-format" ]; then
  echo 'unknown flag: --format' >&2
  exit 125
fi
case "$1 $2" in
  'buildx ls') /bin/cat "$root/builders" ;;
  'buildx create') /bin/cp "$root/created-builders" "$root/builders" ;;
  'buildx inspect') exit 0 ;;
  'context inspect')
    case "$3" in
      default|desktop-linux) printf 'unix:///var/run/docker.sock\n' ;;
      remote-ctx) printf 'ssh://remote-host\n' ;;
      *) exit 1 ;;
    esac ;;
  'buildx build')
    case "$*" in *'--builder desktop-linux'*) echo 'Docker exporter is not supported' >&2; exit 1;; esac
    for arg in "$@"; do
      case "$arg" in type=docker,*) dest=${arg#*dest=}; dest=${dest%%,*}; printf 'archive' > "$dest";; esac
    done ;;
  *) exit 99 ;;
esac
