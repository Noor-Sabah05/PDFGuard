"""Run explicitly with pytest. Requires Playwright and an installed Chrome browser."""

import hashlib
import json
import secrets
import socket
import threading
import time
from contextlib import closing
from urllib.parse import urljoin

import pytest
import uvicorn
from playwright.sync_api import expect, sync_playwright

from backend.app.config import REPO_ROOT, Settings
from backend.app.db.connection import connect
from backend.app.main import create_app
from backend.app.services.users import UserService
from backend.app.util import utcnow
from evaluation.corpus import attachment_pdf


@pytest.fixture
def workspace(tmp_path):
    settings = Settings(data_dir=tmp_path / "data", frontend_dir=REPO_ROOT / "frontend")
    app = create_app(settings)
    password = secrets.token_urlsafe(24)
    with closing(connect(settings.db_path)) as db:
        for role in ("analyst", "viewer", "admin"):
            UserService(db, utcnow).create_user(username=role, role=role, password=password, via="test")

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        server = uvicorn.Server(uvicorn.Config(app, log_level="warning"))
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = time.monotonic() + 10
            while not server.started:
                if not thread.is_alive() or time.monotonic() >= deadline:
                    pytest.fail("The isolated PDFGuard server could not start")
                time.sleep(0.05)
            yield f"http://127.0.0.1:{port}/ui/", password
        finally:
            server.should_exit = True
            thread.join(timeout=10)


def test_case_review_across_roles(workspace):
    url, password = workspace
    sample = attachment_pdf()
    digest = hashlib.sha256(sample).hexdigest()
    with sync_playwright() as playwright:
        browser = playwright.chromium.launch(channel="chrome")
        page = browser.new_page(viewport={"width": 390, "height": 844})
        page.goto(url)
        feedback = page.locator("#upload-feedback")
        case = page.get_by_role("button", name="<em>sample.pdf", exact=True)

        def login(role):
            page.get_by_label("Username", exact=True).fill(role)
            page.get_by_label("Password", exact=True).fill(password)
            page.get_by_role("button", name="Sign in", exact=True).click()
            expect(page.locator("#role")).to_have_text(role)

        def upload(filename, content):
            page.locator("#file").set_input_files(
                {"name": filename, "mimeType": "application/pdf", "buffer": content}
            )
            page.get_by_role("button", name="Analyze file").click()

        login("analyst")
        page.reload()
        expect(page.locator("#role")).to_have_text("analyst")
        assert page.evaluate("document.documentElement.scrollWidth <= window.innerWidth")
        upload("<em>sample.pdf", sample)
        expect(case).to_be_visible(timeout=30000)
        upload("<em>sample.pdf", sample)
        expect(feedback).to_contain_text("Already uploaded")
        expect(page.locator("#total")).to_have_text("1")
        upload("empty.pdf", b"")
        expect(feedback).to_have_text("The uploaded file is not a valid PDF.")
        expect(case.locator("em")).to_have_count(0)
        case.focus()
        page.keyboard.press("Enter")
        dialog = page.get_by_role("dialog")
        expect(dialog).to_contain_text(digest)
        expect(dialog).to_contain_text("Review the listed findings")
        with page.expect_download() as exported:
            page.get_by_role("button", name="Export JSON").click()
        report = json.loads(exported.value.path().read_bytes())
        assert report["case"]["sha256"] == digest
        assert report["analysis"]["risk_score"] == 20
        page.keyboard.press("Escape")
        expect(case).to_be_focused()
        page.get_by_role("button", name="Sign out").click()

        login("viewer")
        expect(page.locator("#upload-panel")).to_be_hidden()
        case.click()
        expect(dialog).to_contain_text(digest)
        expect(page.locator("#export-case")).to_be_hidden()
        denied = page.request.get(urljoin(url, f"/cases/{report['case']['id']}/export"))
        assert denied.status == 403
        page.keyboard.press("Escape")
        page.get_by_role("button", name="Sign out").click()

        login("admin")
        panel = page.locator("#audit-panel")
        panel.get_by_label("Outcome").select_option("denied")
        panel.get_by_role("button", name="Apply filters").click()
        expect(page.locator("#audit-events")).to_contain_text("viewer")
        panel.get_by_role("button", name="Verify audit chain").click()
        expect(page.locator("#verification")).to_contain_text("Chain verified")
        page.get_by_label("/EmbeddedFile", exact=True).fill("40")
        page.get_by_label("Reason for change").fill("Browser integration test")
        page.once("dialog", lambda confirm: confirm.accept())
        page.get_by_role("button", name="Save new version").click()
        expect(page.locator("#rules-status")).to_contain_text("Saved version 2")
        case.click()
        page.get_by_role("button", name="Rerun analysis").click()
        expect(page.locator("#case-feedback")).to_contain_text("History updated", timeout=30000)
        expect(dialog).to_contain_text("low, score 20 · rules v1")
        expect(dialog).to_contain_text("medium, score 40 · rules v2")
        page.keyboard.press("Escape")
        page.context.clear_cookies()
        page.locator("#filters button").click()
        expect(page.locator("#login")).to_be_visible()
        expect(panel).to_be_hidden()
        browser.close()
