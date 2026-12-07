#!/bin/sh
set -eu
installer_dir=$(CDPATH= cd -P "$(dirname "$0")" && pwd)
exec python3 -I "$installer_dir/install_ubuntu.py" "$@"
