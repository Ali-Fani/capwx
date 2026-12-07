"""Fixtures for the browser e2e tests (marker ``e2e``, plan §13.3).

- ``e2e_base_url``: a threaded Django live server on 127.0.0.1 with static files served by
  ``StaticFilesHandler``, so ``/static/capwx/cap.min.js`` and the wasm files are the real vendored
  ones. ``pytest-django``'s ``live_server`` is not used: it requests ``transactional_db``, and the
  test settings deliberately have no database.
- ``browser``: one headless Playwright browser per session, selected by ``CAPWX_E2E_BROWSER``
  (``chromium`` by default, or ``firefox`` / ``webkit``). For Chromium, ``CAPWX_E2E_CHROME`` may
  name a Chrome/Chromium executable; otherwise Playwright's bundled Chromium is used when present,
  else the installed Google Chrome channel.
- ``recorder``: a per-test page with request/response/console recording and a init script that
  captures the widget's ``solve`` and ``error`` events.
"""

from __future__ import annotations

import importlib.util
import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from tests.e2e.support import BASE_HOST, Recorder

# Playwright is an optional dev dependency (the `e2e` group). Without it the browser test
# module cannot even be imported, so skip collecting it instead of erroring.
collect_ignore = (
    [] if importlib.util.find_spec("playwright") else ["test_browser.py", "test_fastapi_browser.py"]
)

# Records widget events in the page. Capture phase on window sees non-bubbling CustomEvents
# dispatched on <cap-widget>.
_CAP_EVENT_INIT = """
window.__capEvents = [];
for (const type of ["solve", "error"]) {
  window.addEventListener(type, (event) => {
    const detail = event.detail && typeof event.detail === "object" ? event.detail : {};
    window.__capEvents.push({
      type,
      code: detail.code ?? null,
      message: detail.message ?? null,
      isCap: detail.isCap ?? null,
    });
  }, true);
}
"""


@pytest.fixture(scope="session")
def e2e_base_url() -> Iterator[str]:
    from django.contrib.staticfiles.handlers import StaticFilesHandler
    from django.test.testcases import LiveServerThread

    thread = LiveServerThread(BASE_HOST, StaticFilesHandler, connections_override={}, port=0)
    thread.daemon = True
    thread.start()
    thread.is_ready.wait(timeout=30)
    if thread.error is not None:
        raise thread.error
    try:
        yield f"http://{BASE_HOST}:{thread.port}"
    finally:
        thread.terminate()


def _launch_options(playwright: Any) -> dict[str, Any]:
    explicit = os.environ.get("CAPWX_E2E_CHROME")
    if explicit:
        return {"executable_path": explicit}
    if Path(playwright.chromium.executable_path).exists():
        return {}
    return {"channel": "chrome"}


_SUPPORTED_BROWSERS = ("chromium", "firefox", "webkit")


@pytest.fixture(scope="session")
def browser() -> Iterator[Any]:
    from playwright.sync_api import sync_playwright

    browser_name = os.environ.get("CAPWX_E2E_BROWSER", "chromium").strip().lower()
    if browser_name not in _SUPPORTED_BROWSERS:
        raise ValueError(
            f"Unsupported CAPWX_E2E_BROWSER={browser_name!r}; expected one of {_SUPPORTED_BROWSERS}"
        )

    with sync_playwright() as playwright:
        if browser_name == "chromium":
            instance = playwright.chromium.launch(headless=True, **_launch_options(playwright))
        else:
            instance = getattr(playwright, browser_name).launch(headless=True)
        try:
            yield instance
        finally:
            instance.close()


@pytest.fixture
def recorder(browser: Any) -> Iterator[Recorder]:
    context = browser.new_context(viewport={"width": 480, "height": 800})
    context.set_default_timeout(120_000)
    page = context.new_page()
    rec = Recorder(page=page, context=context)
    context.on("request", lambda r: rec.requests.append(r))
    page.on("response", lambda r: rec.responses.append(r))
    page.on("console", lambda m: rec.console.append(f"[{m.type}] {m.text}"))
    page.on("pageerror", lambda e: rec.page_errors.append(str(e)))
    page.add_init_script(_CAP_EVENT_INIT)
    try:
        yield rec
    finally:
        context.close()
