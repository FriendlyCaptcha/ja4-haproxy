#!/usr/bin/env python3
"""Generate benchmark haproxy config files."""

import argparse
from pathlib import Path

CONFIGS_DIR = Path(__file__).parent / "configs"

TEMPLATE = """\
global
    nbthread {nbthread}
{global_extra}
defaults
    mode http
    timeout connect 10s
    timeout client  10s
    timeout server  10s

frontend https_frontend
    bind *:8443 ssl crt /etc/haproxy/certs/localhost.pem
{frontend_extra}
    http-request return status 200 content-type text/plain lf-string "OK"
"""

GLOBAL_LUA = """\
    tune.lua.bool-sample-conversion normal
    lua-load /etc/haproxy/noop.lua
"""

GLOBAL_LUA_MT = """\
    tune.lua.bool-sample-conversion normal
    lua-load-per-thread /etc/haproxy/noop.lua
"""

GLOBAL_JA4 = """\
    tune.ssl.capture-buffer-size 512
    tune.lua.bool-sample-conversion normal
    lua-load /etc/haproxy/ja4.lua
"""

GLOBAL_JA4_MT = """\
    tune.ssl.capture-buffer-size 512
    tune.lua.bool-sample-conversion normal
    lua-load-per-thread /etc/haproxy/ja4.lua
"""

GLOBAL_JA4_RAW = """\
    tune.ssl.capture-buffer-size 512
    tune.lua.bool-sample-conversion normal
    lua-load /etc/haproxy/ja4.lua raw
"""

GLOBAL_JA4_RAW_MT = """\
    tune.ssl.capture-buffer-size 512
    tune.lua.bool-sample-conversion normal
    lua-load-per-thread /etc/haproxy/ja4.lua raw
"""

FRONTEND_LUA = """\
    http-request lua.noop
"""

FRONTEND_JA4 = """\
    http-request lua.ja4
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--threads", type=int, default=8)
    args = parser.parse_args()

    configs = [
        ("haproxy.cfg", 1, "", ""),
        ("haproxy-lua.cfg", 1, GLOBAL_LUA, FRONTEND_LUA),
        ("haproxy-ja4.cfg", 1, GLOBAL_JA4, FRONTEND_JA4),
        ("haproxy-mt.cfg", args.threads, "", ""),
        ("haproxy-lua-mt.cfg", args.threads, GLOBAL_LUA_MT, FRONTEND_LUA),
        ("haproxy-ja4-mt.cfg", args.threads, GLOBAL_JA4_MT, FRONTEND_JA4),
        ("haproxy-ja4-raw.cfg", 1, GLOBAL_JA4_RAW, FRONTEND_JA4),
        ("haproxy-ja4-raw-mt.cfg", args.threads, GLOBAL_JA4_RAW_MT, FRONTEND_JA4),
    ]

    CONFIGS_DIR.mkdir(exist_ok=True)
    for name, nbthread, global_extra, frontend_extra in configs:
        config = TEMPLATE.format(
            nbthread=nbthread,
            global_extra=global_extra,
            frontend_extra=frontend_extra,
        )
        (CONFIGS_DIR / name).write_text(config)


if __name__ == "__main__":
    main()
