"""Real Chromium regression: same-page resize, long names, narrow layouts.

No credentials, provider calls or external network needed. All API responses are
synthetic fixtures; only the real application HTML, CSS and JavaScript are loaded.
Run: CG_BROWSER_EXECUTABLE=/usr/bin/chromium python tests/cloud_responsive.py
"""
import json
import os
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import sync_playwright, expect

WEB = Path(__file__).resolve().parents[1] / "chainguard/cloud/web"
ORIGIN = "http://chainguard.test"
WIDTHS = (320, 375, 480, 640, 760, 768, 820, 900, 1024, 1280, 1440, 1920)
LONG_NAME = "example-team-with-a-long-name/" + "security-assessment-for-a-long-repository-name-" * 3
LONG_BRANCH = "refs/heads/feature/" + "very-long-feature-branch-" * 5
PATH = "source/" + "nested-directory/" * 8 + "long_python_file_name.py"
REPOS = [
    {"id": str(i + 1), "full_name": LONG_NAME if i == 0 else f"example-team/repository-{i:02}",
     "private": bool(i % 2), "accessible": True, "default_branch": "main", "pr_checks_enabled": True,
     "policy_profile": "strict", "policy_revision": 2}
    for i in range(38)
]
SCANS = [
    {"id": f"assessment-{i}", "full_name": repo["full_name"], "commit_sha": f"{i:040x}",
     "branch_ref": LONG_BRANCH if i == 0 else "refs/heads/main", "created_at": "2026-12-25T18:00:00Z",
     "completed_at": "2026-12-25T18:00:20Z", "status": "completed", "outcome": "DENY" if i % 2 == 0 else "ALLOW",
     "delivery_state": "sent", "policy_profile": "strict", "policy_revision": 2, "policy_current": True}
    for i, repo in enumerate(REPOS)
]
FINDINGS = [
    {"scanner": "semgrep", "severity": "HIGH", "rule": "rules." + "long-security-rule." * 7,
     "category": "code", "file": PATH, "line": 42}
]
DETAIL = {
    **SCANS[0], "source_sha256": "a" * 64, "retry_available": True, "assessment_attempt": 1,
    "check_delivery_state": "disabled", "trigger_type": "manual",
    "result": {"policy_version":"0.4.0","outcome": "DENY", "signed_evidence": {}, "reasons": ["production high severity: " + FINDINGS[0]["rule"]],
               "technologies": ["python"], "coverage": {"files": 100, "code_files": 80, "binary_files": 2,
                 "language_inventory": [{"language":"python","files":80,"sast_rules":"configured rules"}]},
               "scans": [{"scanner": s, "status": "complete", "findings": 1 if s == "semgrep" else 0}
                         for s in ("baseline-code", "baseline-secrets", "baseline-config", "gitleaks", "semgrep", "trivy")],
               "findings": FINDINGS, "risk_summary": {"groups_total": 1, "groups": [{"file": PATH, "line": 42, "rules": [FINDINGS[0]["rule"]],
                 "severity": "HIGH", "scanners": ["baseline-code", "semgrep"], "finding_indexes": [0]}]}}
}
PROPOSALS = {"enabled": True, "provider": "groq", "publish_enabled": True, "proposals": [{
    "id": "proposal-one", "status": "review", "finding_index": 0, "proposal_sha256": "b" * 64,
    "proposal": {"payload": {"file": PATH, "rationale": "Validate parsed input.", "verification": "Check valid and invalid inputs.",
                 "validation_contract": "functional-v2", "scanner_validation_passed": True, "runtime_validation": {"language":"python","syntax":"passed","baseline_tests":"passed","candidate_tests":"passed","tests_executed":True}, "validation_passed": True, "diff": "--- a/" + PATH + "\n+++ b/" + PATH + "\n+ " + "x" * 180}}
}]}


def route_request(route):
    path = urlsplit(route.request.url).path
    assets = {"/": ("index.html", "text/html"), "/assets/cloud.css": ("cloud.css", "text/css"), "/assets/cloud.js": ("cloud.js", "application/javascript")}
    if path in assets:
        name, content_type = assets[path]
        headers = {"Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'"} if path == "/" else {}
        route.fulfill(status=200, content_type=content_type, headers=headers, body=(WEB / name).read_text())
        return
    responses = {
        "/api/auth/providers": {"google": True},
        "/api/me": {"github_login": "example-team-with-a-long-name", "github_authorized": True,
                    "install_url": "https://github.com/apps/chainguard/installations/new"},
        "/api/workspaces": {"workspaces":[{"id":"personal","name":"Personal workspace","kind":"personal","role":"owner"}]},
        "/api/repositories": {"repositories": REPOS,
                              "available": [{"id": "99", "full_name": LONG_NAME + "-available", "private": False, "default_branch": "main"}]},
        "/api/operations":{"services":[{"service":"cg_worker","online":True}],"queue":{"queued":0,"running":0,"expired_leases":0,"pending_delivery":0,"abandoned_delivery":0}},
        "/api/audit": {"events": [{"action": "repository.policy_changed", "repository_id": "1",
                                  "occurred_at": "2026-12-25T18:00:00Z", "details": {"from":"standard","to":"strict","revision":2}}]},
        "/api/scans": {"scans": SCANS},
        "/api/posture": {"repositories":[{"repository_id":"1","full_name":LONG_NAME,"branch":"main","assessment_id":"assessment-0","commit":"a"*40,"status":"complete","outcome":"DENY","findings":1,"severity_counts":{"HIGH":1}}],"repository_count":38,"complete":12,"incomplete":4,"unassessed":20,"active":2,"severity_counts":{"HIGH":1}},
        "/api/repositories/1/vulnerabilities":{"full_name":LONG_NAME,"branch":"main","current":{"id":"assessment-0","commit":"a"*40},"previous":None,"comparable":False,"counts":{"uncompared":1},"findings":[{**FINDINGS[0],"state":"uncompared"}]},
        "/api/scans/assessment-0": DETAIL,
        "/api/scans/assessment-0/remediations": PROPOSALS,
        "/api/repositories/1/pull-requests": {"pull_requests": [{"number": 123, "title": "Long pull request title " * 7,
            "commit": "a" * 40, "branch": LONG_BRANCH, "draft": False}]},
    }
    if path not in responses:
        route.fulfill(status=404, content_type="application/json", body='{"detail":"Unexpected fixture route"}')
        return
    route.fulfill(status=200, content_type="application/json", body=json.dumps(responses[path]))


def verify_layout(page, label):
    violations = page.evaluate("""() => {
        const viewport = document.documentElement.clientWidth;
        const issues = [];
        if (document.documentElement.scrollWidth > viewport + 2)
          issues.push('document horizontal overflow: ' + document.documentElement.scrollWidth + ' > ' + viewport);
        const selectors = '.panel, .entry, .entry-label, .actions, .button, .quiet, input:not([type=checkbox]), select, .repo-tools, .filters, .repository-name, .sidebar nav button, .detail-head, .detail-branch, .repository-title, .decision-metrics, .finding-header, .proof-evidence, .proof-link, .meta, .meta dd, .repair pre';
        for (const node of document.querySelectorAll(selectors)) {
          if (!node.getClientRects().length) continue;
          const box = node.getBoundingClientRect();
          if (box.left < -2 || box.right > viewport + 2)
            issues.push('out of viewport: ' + node.tagName + '.' + node.className + ' @ ' + box.left + '–' + box.right);
          if (node.matches('.entry-label')) {
            const row = node.closest('.entry');
            if (row && box.width < Math.min(115, row.clientWidth * 0.39))
              issues.push('unreadably narrow row label: ' + box.width + 'px (' + node.textContent.slice(0, 32) + ')');
          }
          if (node.matches('.repository-row .entry-label')) {
            const row = node.closest('.entry');
            if (box.width < Math.min(200,row.clientWidth * 0.55) - 2)
              issues.push('repository label shrank: ' + box.width + 'px');
          }
          if (node.matches('.entry .actions')) {
            const row = node.closest('.entry').getBoundingClientRect();
            if (box.right > row.right + 2 || box.left < row.left - 2) issues.push('row controls escaped row');
          }
          if (node.matches('button, a.button, a.quiet')) {
            if (node.scrollWidth > node.clientWidth + 3) issues.push('control label clipped: ' + node.textContent);
            if (viewport <= 600 && box.height < 42) issues.push('mobile control too short: ' + node.textContent);
          }
        }
        return issues.slice(0, 20);
    }""")
    if violations:
        raise AssertionError(f"{label}: " + "\n".join(violations))


def navigate(page, label):
    control = page.locator("#workspace-nav").get_by_role("button", name=label, exact=True)
    if not control.is_visible():
        page.locator("#nav-toggle").click()
    control.click()


def run():
    with sync_playwright() as pw:
        executable = os.environ.get("CG_BROWSER_EXECUTABLE")
        browser = pw.chromium.launch(headless=True, **({"executable_path": executable} if executable else {}))
        page = browser.new_page(viewport={"width": 1440, "height": 900}, device_scale_factor=1)
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route(ORIGIN + "/**", route_request)
        page.goto(ORIGIN)
        expect(page.locator("#metric-repos")).to_have_text("38")
        expect(page.locator(".coverage-center strong")).to_have_text("32%")
        expect(page.locator(".evidence-grid .evidence-cell")).to_have_count(38)
        expect(page.locator(".evidence-grid .coverage-complete")).to_have_count(12)
        expect(page.locator(".evidence-grid .coverage-incomplete")).to_have_count(4)
        expect(page.locator("#next-action")).to_be_visible()
        expect(page.locator(".sequence-item")).to_have_count(20)
        expect(page.locator(".sequence-deny")).to_have_count(10)
        page.locator('[data-metric="deny"]').click()
        expect(page.locator("#scan-filter")).to_have_value("DENY")
        page.locator("#scan-filter").select_option("all")
        navigate(page, "Overview")
        page.locator(".coverage-line").filter(has=page.locator(".coverage-complete")).click()
        expect(page.locator("#posture-filter")).to_have_value("complete")
        page.locator("#posture-filter").select_option("all")
        navigate(page, "Overview")
        expect(page.locator("html")).to_have_attribute("data-theme","light")
        page.locator("#theme-toggle").click()
        expect(page.locator("html")).to_have_attribute("data-theme","dark")
        for width in WIDTHS:
            page.set_viewport_size({"width":width,"height":900})
            verify_layout(page,f"dark overview at {width}px")
        page.locator("#theme-toggle").click()
        page.set_viewport_size({"width":1440,"height":900})
        page.keyboard.press("Control+k")
        expect(page.locator("#quick-dialog")).to_be_visible()
        page.locator("#quick-search").fill("repository-01")
        expect(page.locator("#quick-results")).to_contain_text("Connected repository")
        page.keyboard.press("Enter")
        expect(page.locator("#quick-dialog")).to_be_hidden()
        expect(page.locator("#connected-search")).to_have_value("example-team/repository-01")
        page.locator("#connected-search").fill("")
        navigate(page, "Overview")
        for width in WIDTHS:
            page.set_viewport_size({"width": width, "height": 900})
            page.evaluate("window.scrollTo(0,0)")
            if page.locator("#view-overview").is_visible():
                verify_layout(page, f"overview at {width}px")
        page.set_viewport_size({"width":375,"height":900})
        expect(page.locator("#workspace-nav")).to_be_hidden()
        page.locator("#nav-toggle").click()
        expect(page.locator("#workspace-nav")).to_be_visible()
        verify_layout(page,"mobile navigation open")
        navigate(page,"Vulnerabilities")
        expect(page.locator("#workspace-nav")).to_be_hidden()
        page.locator("#posture-rows").get_by_role("button",name="Findings",exact=True).click()
        expect(page.locator("#vulnerability-detail")).to_contain_text("No comparison")
        for width in WIDTHS:
            page.set_viewport_size({"width":width,"height":900})
            verify_layout(page,f"vulnerability history at {width}px")
        navigate(page, "Teams & access")
        expect(page.locator("#view-teams")).to_be_visible()
        for width in WIDTHS:
            page.set_viewport_size({"width":width,"height":900})
            verify_layout(page,f"team access at {width}px")
        navigate(page, "Repositories")
        expect(page.locator("#connected .repository-row")).to_have_count(15)
        expect(page.locator("#connected-count")).to_have_text("1–15 of 38 connected")
        for width in WIDTHS:
            page.set_viewport_size({"width": width, "height": 900})
            verify_layout(page, f"repositories at {width}px")
        page.set_viewport_size({"width": 820, "height": 900})
        page.locator("#connected-next").click()
        expect(page.locator("#connected-count")).to_have_text("16–30 of 38 connected")
        page.locator("#connected-search").fill("long-repository-name")
        expect(page.locator("#connected .repository-row")).to_have_count(1)
        assert not page.locator("#repository-onboarding").evaluate("node => node.open")
        page.locator("#repository-onboarding > summary").click()
        expect(page.locator("#repository-selection")).to_be_visible()
        for width in (320,768,1440):
            page.set_viewport_size({"width":width,"height":900})
            verify_layout(page,f"repository enrollment at {width}px")
        page.locator("#repository-onboarding > summary").click()
        page.locator("#connected .repo-management summary").click()
        page.locator("#connected").get_by_role("button", name="Policy", exact=True).click()
        expect(page.locator("#policy-panel")).to_be_visible()
        for width in (320, 768, 1024, 1440):
            page.set_viewport_size({"width": width, "height": 900})
            verify_layout(page, f"policy at {width}px")
        page.locator("#policy-panel").get_by_role("button", name="Close", exact=True).click()
        page.locator("#connected").get_by_role("button", name="Pull requests", exact=True).click()
        expect(page.locator("#pull-request-panel")).to_contain_text("Long pull request title")
        for width in (320, 768, 1024, 1440):
            page.set_viewport_size({"width": width, "height": 900})
            verify_layout(page, f"pull requests at {width}px")
        navigate(page, "Assessments")
        expect(page.locator("#scans .entry")).to_have_count(12)
        page.locator("#scan-next").click()
        expect(page.locator("#scan-count")).to_have_text("13–24 of 38 assessments")
        page.locator("#scan-prev").click()
        page.locator("#scans").get_by_role("button", name="Details for "+LONG_NAME+" at "+SCANS[0]["commit_sha"][:12], exact=True).click()
        expect(page.locator("#scan-detail")).to_contain_text("AI remediation")
        expect(page.locator(".proof-chain .proof-step")).to_have_count(6)
        expect(page.locator(".proof-chain .proof-done")).to_have_count(4)
        page.locator(".report-nav").get_by_role("button",name="Findings",exact=True).click()
        expect(page.locator("#scan-detail h3").filter(has_text="Findings")).to_be_visible()
        assert page.locator(".detail-branch").get_attribute("title") == LONG_BRANCH.removeprefix("refs/heads/")
        expect(page.locator("#scan-detail .repository-title")).to_have_attribute("title",LONG_NAME)
        assert page.locator("#scan-detail .repository-title").evaluate("(e) => e.getBoundingClientRect().height <= parseFloat(getComputedStyle(e).lineHeight)*2 + 1")
        assert abs(page.locator("#sidebar").bounding_box()["width"] - page.evaluate("document.documentElement.clientWidth")) < 2
        assert page.locator(".detail-branch").evaluate("(e) => e.scrollWidth > e.clientWidth")
        assert page.locator("#scan-detail > .detail-block > h3").all_text_contents()[:3] == ["Policy decision", "Findings (1)", "AI remediation"]
        assert not page.locator(".finding-filter").evaluate("(e) => e.open")
        page.locator(".finding-filter summary").click()
        page.get_by_label("Search findings",exact=True).fill("unmatched")
        expect(page.locator("#scan-detail")).to_contain_text("No findings match the selected filters.")
        page.get_by_label("Search findings",exact=True).fill("")
        page.get_by_label("Severity",exact=True).select_option("CRITICAL")
        expect(page.locator("#scan-detail")).to_contain_text("0 of 1 displayed findings")
        page.get_by_label("Severity",exact=True).select_option("HIGH")
        expect(page.locator("#scan-detail")).to_contain_text("1 of 1 displayed findings")
        page.locator("#scan-detail").get_by_role("button",name="Refresh details",exact=True).click()
        expect(page.get_by_label("Severity",exact=True)).to_have_value("HIGH")
        page.locator("#scan-detail details").filter(has_text="Technical assessment details").locator("summary").click()
        page.locator("#scan-detail .finding-review summary").click()
        expect(page.locator("#scan-detail .finding-details")).to_be_visible()
        for width in WIDTHS:
            page.set_viewport_size({"width": width, "height": 900})
            verify_layout(page, f"assessment details at {width}px")
            assert page.locator("#scan-detail .repository-title").evaluate("(e) => e.getBoundingClientRect().height <= parseFloat(getComputedStyle(e).lineHeight)*2 + 1"), f"repository heading at {width}px"
        # At a truly wide workspace, the open assessment has an adjacent history.
        page.set_viewport_size({"width": 1920, "height": 900})
        history = page.locator("#assessment-history").bounding_box()
        detail = page.locator("#scan-detail").bounding_box()
        assert abs(history["y"] - detail["y"]) < 2 and history["x"] < detail["x"], "wide split assessment layout"
        # At narrow widths, content must stack; it must never vanish or squeeze.
        page.set_viewport_size({"width": 375, "height": 900})
        history = page.locator("#assessment-history").bounding_box()
        detail = page.locator("#scan-detail").bounding_box()
        assert detail["y"] >= history["y"] + history["height"], "narrow stacked assessment layout"
        assert page.locator("#scan-detail .repository-title").evaluate("(e) => e.scrollHeight > e.clientHeight")
        page.locator("#scan-detail").get_by_role("button", name="Close", exact=True).click()
        expect(page.locator("#scan-detail")).to_be_hidden()
        navigate(page, "Activity")
        verify_layout(page, "activity at 375px")
        assert not errors, errors
        screenshot_dir = os.environ.get("CG_RESPONSIVE_SCREENSHOTS")
        if screenshot_dir:
            directory = Path(screenshot_dir)
            directory.mkdir(parents=True, exist_ok=True)
            navigate(page, "Overview")
            for width in (375,1440):
                page.set_viewport_size({"width":width,"height":900})
                page.evaluate("window.scrollTo(0,0)")
                page.screenshot(path=str(directory / f"overview-light-{width}.png"), animations="disabled")
                page.locator("#theme-toggle").click()
                page.evaluate("window.scrollTo(0,0)")
                page.screenshot(path=str(directory / f"overview-dark-{width}.png"), animations="disabled")
                page.locator("#theme-toggle").click()
            navigate(page, "Repositories")
            page.locator("#connected-search").fill("repository-01")
            for width in (375, 820, 1440):
                page.set_viewport_size({"width": width, "height": 900})
                page.locator("#connected").scroll_into_view_if_needed()
                page.screenshot(path=str(directory / f"repositories-{width}.png"), animations="disabled")
            navigate(page, "Assessments")
            page.locator("#scans").get_by_role("button", name="Details for "+LONG_NAME+" at "+SCANS[0]["commit_sha"][:12], exact=True).click()
            expect(page.locator("#scan-detail")).to_contain_text("AI remediation")
            for width in (375, 1440, 1920):
                page.set_viewport_size({"width": width, "height": 900})
                page.locator("#scan-detail").evaluate("node => node.scrollIntoView({block:'start'})")
                page.screenshot(path=str(directory / f"assessments-{width}.png"), animations="disabled")
        browser.close()
        print(f"Responsive browser checks passed at {len(WIDTHS)} viewport widths, 320–1920px.")


if __name__ == "__main__":
    run()
