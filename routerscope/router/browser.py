"""Read versions from a router page in a browser where the user logs in.

RouterScope never asks for, reads or stores the password, and clicks nothing."""
import shutil

from routerscope.router import statuspage


def read_page(page) -> dict[str, str]:
    """Search the visible text of the page and each of its frames."""
    found: dict[str, str] = {}
    for frame in page.frames:
        try:
            text = frame.inner_text("body", timeout=3000)
        except Exception:  # a frame can vanish or be empty while the router redraws
            continue
        for key, value in statuspage.parse(text).items():
            found.setdefault(key, value)
    return found


def collect(url: str, wait) -> dict[str, str]:
    """wait() returns once the user has the status page on screen."""
    from playwright.sync_api import sync_playwright  # optional dependency
    system = shutil.which("chromium-browser") or shutil.which("chromium")
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=False, executable_path=system)
        try:
            # temporary profile: cookies are discarded on close
            context = browser.new_context(ignore_https_errors=True)
            page = context.new_page()
            page.goto(url)
            wait()
            found: dict[str, str] = {}
            for tab in context.pages:
                for key, value in read_page(tab).items():
                    found.setdefault(key, value)
            return found
        finally:
            browser.close()
