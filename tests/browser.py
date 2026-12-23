"""Optional Chromium smoke test. Creates lab records and one test user."""
from playwright.sync_api import sync_playwright
import base64, json, os, re, secrets, urllib.request
from pathlib import Path

server = os.environ.get("ARCSYN_URL", "http://127.0.0.1:8080").rstrip("/")
admin_name = os.environ.get("LAB_ADMIN_USERNAME", "admin").strip()
admin_password = os.environ["LAB_ADMIN_PASSWORD"].strip()

def post(path, payload, token=None):
    """Call the API directly, as the agent or a second administrator would."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + token
    request = urllib.request.Request(server + "/api/" + path, data=json.dumps(payload).encode(), headers=headers)
    with urllib.request.urlopen(request, timeout=10) as r:
        return json.load(r)

def new_key():
    return base64.b64encode(secrets.token_bytes(32)).decode()

def sign_in(tab, username, password):
    tab.get_by_label("Username").fill(username)
    tab.get_by_label("Password").fill(password)
    tab.get_by_role("button", name="Sign in").click()

with sync_playwright() as p:
    browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM") or None)
    tab = browser.new_page(viewport={"width": 1280, "height": 800})
    tab.set_default_timeout(12500)
    errors = []
    tab.on("pageerror", lambda err: errors.append(str(err)))
    tab.on("console", lambda m: "Content Security Policy" in m.text and errors.append(m.text))
    tab.goto(server)

    sign_in(tab, admin_name, "wrong password!")
    tab.get_by_text("Incorrect username or password.").wait_for()
    sign_in(tab, admin_name, admin_password)
    row_of = lambda name: tab.get_by_role("row").filter(has_text=name)

    # Adding a device without a key issues a single-use enrollment key.
    name = "lab-" + secrets.token_hex(3)
    tab.get_by_role("button", name="Add device").click()
    dialog = tab.get_by_role("dialog")
    dialog.get_by_label("Hostname").fill(name)
    dialog.get_by_role("button", name="Add device").click()
    command = tab.get_by_label("Enrollment command").inner_text()
    key = re.search(r"--key (ase_\S+)", command).group(1)
    assert command.startswith(f"arcsyn-agent enroll --server {server} "), command
    tab.get_by_role("button", name="Done").click()
    row_of(name).get_by_text("enrolling").wait_for()

    # The agent enrolls with the key; the device moves to pending review.
    post("enroll", {"enrollment_key": key, "public_key": new_key()})
    tab.get_by_role("link", name="Audit log").click()
    tab.get_by_role("link", name="Devices").click()
    row_of(name).get_by_text("pending").wait_for()

    row_of(name).get_by_text("Review").click()
    tab.get_by_label("Reason").fill("Lab review")
    tab.get_by_text("Save decision").click()
    row_of(name).get_by_text("approved").wait_for()
    if os.environ.get("PREVIEW"):
        tab.screenshot(path=os.environ["PREVIEW"])

    # A stale review shows the fresh state instead of failing repeatedly.
    second_admin = post("login", {"username": admin_name, "password": admin_password})["token"]
    device_id = next(d["id"] for d in json.load(urllib.request.urlopen(urllib.request.Request(
        server + "/api/devices", headers={"Authorization": "Bearer " + second_admin}))) if d["name"] == name)
    row_of(name).get_by_text("Review").click()
    post(f"devices/{device_id}/decisions", {"revision": 3, "state": "quarantined", "reason": "Changed in another tab"}, second_admin)
    tab.get_by_label("Reason").fill("Stale decision")
    tab.get_by_text("Save decision").click()
    tab.get_by_text("changed to quarantined (revision 4)").wait_for()
    assert tab.get_by_label("New status").locator("option").all_inner_texts() == ["approved", "revoked"]
    tab.get_by_text("Save decision").click()
    row_of(name).get_by_text("approved").wait_for()

    tab.get_by_role("link", name="Audit log").click()
    tab.get_by_text("Lab review", exact=True).first.wait_for()
    tab.get_by_text("Enrolled with an enrollment key").first.wait_for()

    # Approved devices get an overlay address. Access comes from groups and rules.
    tab.get_by_role("link", name="Devices").click()
    row_of(name).get_by_text("100.96.").wait_for()
    suffix = secrets.token_hex(3)
    clients, web = "clients-" + suffix, "web-" + suffix
    tab.get_by_role("link", name="Access").click()
    for group in (clients, web):
        tab.get_by_label("Group name").fill(group)
        tab.get_by_role("button", name="Create group").click()
        tab.get_by_role("article", name="Group " + group).wait_for()
    # Joining a group from the review dialog bumps the revision; a decision still applies.
    tab.get_by_role("link", name="Devices").click()
    row_of(name).get_by_text("Review").click()
    tab.get_by_text("Not in any group yet.").wait_for()
    tab.get_by_label("Group to join").select_option(label=web)
    tab.get_by_role("button", name="Add to group").click()
    tab.get_by_role("button", name="Remove from group " + web).wait_for()
    tab.get_by_label("Reason").fill("Decided after joining a group")
    tab.get_by_text("Save decision").click()
    row_of(name).get_by_text("quarantined").wait_for()
    # A port rule between the groups; ports are shown in canonical order.
    tab.get_by_role("link", name="Access").click()
    tab.get_by_role("article", name="Group " + web).get_by_text(name, exact=True).wait_for()
    tab.get_by_label("From group").select_option(label=clients)
    tab.get_by_label("To group").select_option(label=web)
    tab.get_by_label("Ports").fill("443, 22")
    tab.get_by_role("button", name="Add rule").click()
    rule = tab.get_by_role("row").filter(has_text=clients).filter(has_text=web)
    rule.get_by_text("TCP 22, 443").wait_for()
    tab.get_by_label("Ports").fill("99999")
    tab.get_by_role("button", name="Add rule").click()
    tab.get_by_text("List ports from 1 to 65535").wait_for()
    # Groups in use cannot be deleted; the reason is shown.
    tab.get_by_role("button", name="Delete group " + web).click()
    tab.get_by_text("Rules use this group").wait_for()
    tab.get_by_label("Protocol").select_option("icmp")
    assert tab.get_by_label("Ports").count() == 0
    # Group, rule and account events appear in the audit log with device decisions.
    tab.get_by_role("link", name="Audit log").click()
    tab.get_by_text("Added to group " + web).first.wait_for()
    tab.get_by_text(f"{clients} → {web}").first.wait_for()
    tab.get_by_text("Rule added").first.wait_for()
    tab.get_by_text("Signed in").first.wait_for()
    # The audit filter is a URL search param.
    tab.get_by_role("group", name="Audit filter").get_by_role("link", name="Device changes").click()
    tab.wait_for_url(re.compile(r"/audit\?kind=device$"))
    tab.get_by_text("Added to group " + web).first.wait_for()
    assert tab.get_by_text("Rule added").count() == 0
    tab.get_by_role("link", name="Everything").click()
    tab.wait_for_url(re.compile(r"/audit$"))
    tab.get_by_text("Rule added").first.wait_for()

    # Device table sorting is a URL search param too, and marks the sorted column.
    tab.get_by_role("link", name="Devices").click()
    tab.get_by_role("button", name="Device", exact=True).click()
    tab.wait_for_url(re.compile(r"\?sort=name$"))
    assert tab.get_by_role("columnheader", name="Device").get_attribute("aria-sort") == "ascending"
    device_names = lambda: tab.get_by_role("table", name="Devices").locator("tbody tr td:first-child").all_inner_texts()
    ascending = device_names()
    tab.get_by_role("button", name="Device", exact=True).click()
    tab.wait_for_url(re.compile(r"\?sort=-name$"))
    # Natural order (lab-9 before lab-10), so compare with the ascending view, not Python's sort.
    assert device_names() == ascending[::-1], (ascending, device_names())
    tab.get_by_role("button", name="quarantined").click()
    tab.wait_for_url(re.compile(r"status=quarantined"))
    row_of(name).wait_for()

    # Overview charts render from /api/stats and the device list, with exact values alongside.
    tab.get_by_role("link", name="Overview").click()
    for chart in ("Audit events per day by kind", "Devices by status", "Agents by check-in freshness"):
        tab.get_by_role("img", name=chart).wait_for()
    assert tab.locator(".ts-chart-host svg rect, .ts-chart-host svg path").count() > 0
    status_card = tab.locator("section").filter(has=tab.get_by_role("heading", name="Devices by status"))
    status_card.get_by_text("Show values").click()
    counts = status_card.get_by_role("table", name="Devices by status")
    assert int(counts.get_by_role("row").filter(has_text="quarantined").locator("td").nth(1).inner_text()) >= 1
    activity_card = tab.locator("section").filter(has=tab.get_by_role("heading", name="Audit activity"))
    activity_card.get_by_text("Show values").click()
    today = activity_card.get_by_role("table", name="Audit events per day").locator("tbody tr").last
    assert int(today.locator("td").nth(4).inner_text()) >= 1, "today's sign-ins"

    # Administrators create accounts for the console and the agent.
    member, member_password = "qa-" + secrets.token_hex(3), secrets.token_urlsafe(16)
    tab.get_by_role("link", name="Users").click()
    tab.get_by_role("button", name="Add user").click()
    dialog = tab.get_by_role("dialog")
    dialog.get_by_label("Username").fill(member)
    dialog.get_by_role("button", name="Generate").click()
    assert len(dialog.locator("input[name=password]").input_value()) == 24
    dialog.locator("input[name=password]").fill(member_password)
    dialog.get_by_role("button", name="Add user").click()
    row_of(member).get_by_text("Active").wait_for()

    # Mobile layout does not scroll sideways.
    tab.set_viewport_size({"width": 390, "height": 830})
    tab.get_by_role("link", name="Devices").click()
    tab.get_by_label("Search devices").fill(name)
    tab.get_by_text(name, exact=True).wait_for()
    assert tab.evaluate("document.documentElement.scrollWidth<=innerWidth")
    tab.get_by_role("link", name="Overview").click()
    tab.get_by_role("img", name="Audit events per day by kind").wait_for()
    assert tab.evaluate("document.documentElement.scrollWidth<=innerWidth"), "overview on a phone"
    tab.set_viewport_size({"width": 1280, "height": 800})

    # The change log page shows each component's version from comparison.md.
    versions = dict(re.findall(r"^\| (\w+) \| (\d+\.\d+\.\d+) \|", (Path(__file__).parent.parent / "comparison.md").read_text(encoding="utf-8"), re.M))
    assert {"Backend", "Frontend", "Agent", "Deployment"} <= versions.keys(), versions
    tab.get_by_role("link", name="Change log").click()
    # The tab bar scrolls sideways on phones but never vertically (no stray scrollbar).
    assert tab.get_by_role("tablist").evaluate("e => e.scrollHeight <= e.clientHeight")
    # One tab per component; only the selected one's history is shown.
    for component, version in versions.items():
        tab.get_by_role("tab", name=f"{component} {version}").click()
        panel = tab.get_by_role("tabpanel")
        panel.get_by_role("heading", name=f"{component} {version}").wait_for()
        assert panel.get_by_role("heading").count() == 1
    tab.get_by_role("tab", name="Project").click()
    tab.get_by_role("tabpanel").get_by_role("heading", name="Project").wait_for()
    # Arrow keys move between tabs.
    tab.keyboard.press("Home")
    assert tab.get_by_role("tab", selected=True).inner_text().startswith("Backend")
    tab.keyboard.press("ArrowRight")
    assert tab.get_by_role("tab", selected=True).inner_text().startswith("Frontend")
    # A version card opens its component's tab.
    tab.get_by_role("button", name=f"Agent {versions['Agent']}").click()
    assert tab.get_by_role("tab", selected=True).inner_text().startswith("Agent")
    tab.get_by_role("tabpanel").get_by_text("Breaking").first.wait_for()

    # Dark is the default theme; the theme menu switches it and the choice persists.
    html_class = lambda page: page.evaluate("document.documentElement.className")
    assert html_class(tab) == "dark", html_class(tab)
    def choose_theme(name):
        tab.get_by_role("button", name="Theme").click()
        tab.get_by_role("menuitemradio", name=name).click()
    choose_theme("Light")
    assert html_class(tab) == "light", html_class(tab)
    # theme.js applies the stored choice before the app script runs; checked after a reload below.
    page = urllib.request.urlopen(server).read().decode()
    assert page.index('src="/theme.js"') < page.index('type="module"'), "theme.js must load first"

    # A session rejected mid-way returns to the sign-in screen.
    tab.route("**/api/devices", lambda route: route.fulfill(status=401, body="Sign in to continue."))
    tab.get_by_role("link", name="Audit log").click()
    tab.get_by_role("link", name="Devices").click()
    tab.get_by_text("Your session ended. Sign in again.").wait_for()
    tab.unroute("**/api/devices")
    tab.reload()
    tab.get_by_role("button", name="Sign in").wait_for()
    assert html_class(tab) == "light", "the theme choice survives a page load"
    choose_theme("Dark")
    assert html_class(tab) == "dark", html_class(tab)

    # A user-role account sees only its own devices and the agent command.
    sign_in(tab, member, member_password)
    tab.get_by_role("heading", name="My devices").wait_for()
    assert tab.get_by_label("Agent sign-in command").inner_text().endswith(f"--username {member}")
    assert tab.get_by_role("link", name="Users").count() == 0
    assert tab.get_by_role("link", name="Change log").count() == 0
    member_token = post("login", {"username": member, "password": member_password})["token"]
    laptop = "laptop-" + secrets.token_hex(3)
    post("enroll", {"name": laptop, "public_key": new_key()}, member_token)
    tab.reload()
    sign_in(tab, member, member_password)
    tab.get_by_text(laptop).wait_for()
    tab.get_by_role("button", name="Sign out").click()
    tab.get_by_role("button", name="Sign in").wait_for()

    assert not errors, errors
    browser.close()
    print("PASS: password sign-in, enrollment key, review, stale review, audit and its filter, groups and rules, sorting, overview charts, change log, theme, users, "
          "mobile layout, session expiry and user-role view")
