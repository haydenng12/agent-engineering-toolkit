#!/usr/bin/env bash
# Run inside a Linux host/WSL2 with an already configured, approved Docker
# daemon. Does not install runtimes, download images or call model APIs.
set -euo pipefail
: "\${AET_SANDBOX_TEST_IMAGE:?Set an existing exact local image ID}"
case "$AET_SANDBOX_TEST_IMAGE" in sha256:*) ;; *) exit 2;; esac
docker info --format '{{.OSType}} cgroup={{.CgroupVersion}} server={{.ServerVersion}}'
uname -sr
python -m unittest discover -s tests/sandbox_real -v
