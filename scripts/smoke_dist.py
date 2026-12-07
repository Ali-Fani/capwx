"""Smoke-test an installed capwx distribution (wheel or sdist) in a clean environment.

Usage: ``python scripts/smoke_dist.py [--forbid-path <dir>]``

Verifies:
1. ``import capwx`` loads from the installed environment (not from ``--forbid-path``, e.g. ``src/``).
2. Standalone ``create_challenge -> solve -> redeem -> validate_token`` round trip works for
   ``sha256-pow`` (and for ``hashwx`` when ``capwx.hashwx_available()`` is True).
3. A minimal Django project can configure ``capwx.contrib.django`` and pass ``capwx_check``.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from pathlib import Path
from typing import Any

import capwx
from capwx import CapConfig, MemoryStore, create_challenge, redeem, validate_token
from capwx.protocols import hashwx

_U64 = (1 << 64) - 1
_SECRET = "smoke-test-secret-0123456789abcdef"


def _solve_sha256(payload: dict[str, Any]) -> dict[str, int]:
    salt, target = payload["salt"], payload["target"]
    nonce = 0
    while not hashlib.sha256(f"{salt}{nonce}".encode()).hexdigest().startswith(target):
        nonce += 1
    return {"nonce": nonce}


def _solve_hashwx(payload: dict[str, Any]) -> dict[str, int]:
    engine = hashwx.get_engine(None)
    challenge = bytes.fromhex(payload["c"])
    target = _U64 // payload["d"]
    per_hash = payload["n"]
    nonce = 0
    while True:
        seed = hashlib.sha256(challenge + (nonce // per_hash).to_bytes(8, "little")).digest()
        if engine.hash(seed, nonce) <= target:
            return {"nonce": nonce}
        nonce += 1


def _run_round_trip(protocol: str) -> None:
    store = MemoryStore()
    config = CapConfig(
        secret=_SECRET,
        protocols=(protocol,),
        sha256_difficulty=1,
        hashwx_difficulty=250,
    )
    challenge = create_challenge(config)
    solutions = [
        _solve_sha256(c["payload"])
        if c["protocol"] == "sha256-pow"
        else _solve_hashwx(c["payload"])
        for c in challenge["challenges"]
    ]
    result = redeem(
        config,
        {"token": challenge["token"], "solutions": solutions},
        nonce_store=store,
        token_store=store,
    )
    assert result.success and result.token, f"{protocol} redeem failed: {result.reason}"
    assert validate_token(config, result.token, token_store=store), f"{protocol} token invalid"
    assert not validate_token(config, result.token, token_store=store), (
        f"{protocol} token was not single-use"
    )


def _run_django_check() -> None:
    import django
    from django.conf import settings
    from django.core.management import call_command

    protocols = (
        ["hashwx", "instrumentation"]
        if capwx.hashwx_available()
        else ["sha256-pow", "instrumentation"]
    )
    settings.configure(
        SECRET_KEY="smoke-test-only",
        INSTALLED_APPS=[
            "django.contrib.staticfiles",
            "capwx.contrib.django",
        ],
        CACHES={
            "default": {
                "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            }
        },
        STATIC_URL="/static/",
        CAPWX={
            "SECRET": _SECRET,
            "STORE": "capwx.stores.django_cache.DjangoCacheStore",
            "STORE_OPTIONS": {"alias": "default"},
            "PROTOCOLS": protocols,
            "SITES": {"default": {}},
        },
    )
    django.setup()
    call_command("capwx_check")


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--forbid-path",
        type=Path,
        default=None,
        help="Fail if capwx.__file__ resolves inside this directory.",
    )
    args = parser.parse_args(argv)

    installed_path = Path(capwx.__file__).resolve()
    print(f"capwx {capwx.__version__} imported from {installed_path}")
    if args.forbid_path is not None:
        forbidden = args.forbid_path.resolve()
        if installed_path.is_relative_to(forbidden):
            raise RuntimeError(f"capwx imported from forbidden path {forbidden}: {installed_path}")

    _run_round_trip("sha256-pow")
    print("standalone round trip (sha256-pow): OK")
    if capwx.hashwx_available():
        _run_round_trip("hashwx")
        print("standalone round trip (hashwx): OK")
    else:
        print("standalone round trip (hashwx): skipped (wasmtime unavailable)")

    _run_django_check()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
