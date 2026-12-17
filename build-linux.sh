#!/usr/bin/env bash
# Сборка выполняется внутри Ubuntu 24.04 с Python 3.14 и зависимостями из lock-файла.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
python -c 'import sys, platform; assert sys.platform == "linux" and platform.machine() == "x86_64"; assert sys.version_info[:2] == (3, 14)'
: "${TMPDIR:?Set TMPDIR to an isolated build directory}"
mkdir -p "$TMPDIR" /work/dist /work/build
mkdir -p "$HOME"
export RUFF_CACHE_DIR=/work/ruff-cache
python -m pip check
python -m ruff check constants.py models.py password_manager_app.py password_manager_ui.py record_window.py ui_compat.py password_safe utils tests
PASSWORD_SAFE_GUI_SMOKE=1 xvfb-run -a python -m unittest discover -s tests -v
python -I -m PyInstaller --noconfirm --windowed --name passwordSafe \
    --distpath /work/dist --workpath /work/build --specpath /work \
    --collect-all customtkinter password_manager_app.py
cp packaging/linux/README.txt /work/dist/passwordSafe/README-linux.txt
# Проверка GUI из упакованного приложения в изолированном HOME.
mkdir -p /work/smoke-home
set +e
HOME=/work/smoke-home PASSWORD_SAFE_DATA_DIR=/work/smoke-home/data \
    xvfb-run -a timeout 10s /work/dist/passwordSafe/passwordSafe > /work/smoke.log 2>&1
status=$?
set -e
if [[ "$status" != 124 ]] || [[ -s /work/smoke.log ]]; then
    printf 'Packaged GUI smoke test failed (status %s); see /work/smoke.log\n' "$status" >&2
    exit 1
fi
# The same executable must answer Chrome on stdout without a display or a vault.
python - /work/dist/passwordSafe/passwordSafe /work/smoke-home <<'PY'
import json
import os
import struct
import subprocess
import sys

env = {**os.environ, "HOME": sys.argv[2], "PASSWORD_SAFE_DATA_DIR": sys.argv[2] + "/data"}
env.pop("DISPLAY", None)
env.pop("WAYLAND_DISPLAY", None)
header = struct.Struct("=I")
request = json.dumps({"requestId": 1, "operation": "list", "offset": 0, "limit": 1}).encode()
host = subprocess.run(
    [sys.argv[1], "chrome-extension://" + "a" * 32 + "/"],
    input=header.pack(len(request)) + request, capture_output=True, check=True, timeout=10, env=env,
)
size, = header.unpack_from(host.stdout)
assert size == len(host.stdout) - header.size
assert json.loads(host.stdout[header.size:]) == {"ok": False, "error": "disconnected", "requestId": 1}
assert not host.stderr
PY
tar -C /work/dist -czf /work/dist/passwordSafe-linux-x86_64.tar.gz passwordSafe
(cd /work/dist && sha256sum passwordSafe-linux-x86_64.tar.gz > passwordSafe-linux-x86_64.tar.gz.sha256)
printf 'Created /work/dist/passwordSafe-linux-x86_64.tar.gz\n'
