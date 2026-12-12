"""What agents get: markdown by content negotiation on the public pages, with Vary: Accept."""

from __future__ import annotations

import pytest

from blackbox.hosted import Store, wants_markdown

from pro_fixtures import Server, ingest, make_mixed_study, secrets_of

MD = {"Accept": "text/markdown"}
BROWSER = {"Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}


@pytest.fixture
def mixed(tmp_path):
    return make_mixed_study(tmp_path)


@pytest.fixture
def server(tmp_path, mixed):
    store = Store(tmp_path / "web" / "studies.db")
    ingest(store, mixed)
    srv = Server(store, {"sample_study": "mixed-study", "sample_run": mixed["open_runs"][0][-6:],
                         "base_url": "https://stella.test"})
    yield srv
    srv.close()
    store.close()


def _get(server, path, headers=None):
    status, body, headers_ = server.request("GET", path, headers=headers)
    return status, body.decode("utf-8"), {k.lower(): v for k, v in headers_}


def test_wants_markdown():
    assert wants_markdown("text/markdown")
    assert wants_markdown("text/markdown, text/plain;q=0.5, */*;q=0.1")
    assert wants_markdown("text/markdown;charset=utf-8")
    assert wants_markdown("text/markdown, text/html;q=0")
    assert not wants_markdown(None) and not wants_markdown("") and not wants_markdown("*/*")
    assert not wants_markdown("text/html, text/markdown")
    assert not wants_markdown(BROWSER["Accept"])
    assert not wants_markdown("text/markdown;q=0")


def test_root_negotiates(server):
    status, md, h = _get(server, "/", MD)
    assert status == 200 and h["content-type"].startswith("text/markdown") and h["vary"] == "Accept"
    assert md == _get(server, "/leaderboard.md")[1]
    status, page, h = _get(server, "/", BROWSER)
    assert status == 200 and h["content-type"].startswith("text/html") and h["vary"] == "Accept"
    assert page == _get(server, "/")[1] and page.startswith("<!doctype html>")


def test_board_negotiates(server):
    status, md, h = _get(server, "/boards/mixed-study", MD)
    assert status == 200 and h["content-type"].startswith("text/markdown") and h["vary"] == "Accept"
    assert md == _get(server, "/boards/mixed-study.md")[1]
    status, page, h = _get(server, "/boards/mixed-study", BROWSER)
    assert status == 200 and page.startswith("<!doctype html>") and h["vary"] == "Accept"


def test_sample_negotiates(server, mixed):
    status, md, h = _get(server, "/sample", MD)
    assert status == 200 and h["content-type"].startswith("text/markdown") and h["vary"] == "Accept"
    assert md.startswith("# Sample run evidence: ") and "## Which rule fired" in md
    assert "Reported by the agent: " in md and "Observed by the machine: " in md and "## Signed ledger" in md
    assert "https://stella.test/sample" in md and "<" not in md
    for s in secrets_of(mixed) + [o["run_id"] for o in mixed["outcomes"]] + [mixed["open_stem"]]:
        assert s not in md
    status, page, h = _get(server, "/sample", BROWSER)
    assert status == 200 and page.startswith("<!doctype html>") and h["vary"] == "Accept"
    assert "content-security-policy" in h


def test_sample_markdown_without_an_open_run(tmp_path, mixed):
    from blackbox.bundle import build_bundle

    store = Store(tmp_path / "none" / "studies.db")
    bundle = build_bundle(mixed["dir"], mixed["pub"])
    bundle["runs"] = [r for r in bundle["runs"] if r["outcome"]["run_id"] in mixed["sealed_runs"]]
    bundle["ledgers"] = {}
    store.ingest_bundle(bundle)
    srv = Server(store, {"sample_study": "mixed-study", "sample_run": mixed["sealed_runs"][0]})
    try:
        status, md, h = _get(srv, "/sample", MD)
        assert status == 200 and "No open run to show yet" in md and h["vary"] == "Accept"
        for s in secrets_of(mixed):
            assert s not in md
    finally:
        srv.close()
        store.close()


LINKS_404 = ("https://stella.test/", "https://stella.test/leaderboard.md", "https://stella.test/sample",
             "https://stella.test/llms.txt", "https://stella.test/sitemap.xml", "https://stella.test/studies")


@pytest.mark.parametrize("path", ["/nope-echo-me", "/boards/echo-me", "/boards/echo-me.md",
                                  "/nope-echo-me?q=echo-me", "/a/b/echo-me"])
def test_markdown_404(server, path):
    status, md, h = _get(server, path, MD | {"X-Echo": "echo-me", "Referer": "https://echo-me.example/"})
    assert status == 404 and h["content-type"].startswith("text/markdown") and h["vary"] == "Accept"
    assert md.startswith("# Not found") and "Stella leaderboard" in md
    for link in LINKS_404:
        assert f"({link})" in md
    assert "echo-me" not in md and "nope" not in md and "<" not in md


def test_html_and_json_404s_stay_as_they_were(server):
    status, page, h = _get(server, "/boards/nope", BROWSER)
    assert status == 404 and page.startswith("<!doctype html>") and "noindex" in page and h["vary"] == "Accept"
    status, body, h = _get(server, "/nope", BROWSER)
    assert status == 404 and h["content-type"] == "application/json" and '"not found"' in body
    assert h["vary"] == "Accept"
    status, body, h = _get(server, "/nope")
    assert status == 404 and h["content-type"] == "application/json"
    # subscriber, admin and integrity paths keep their JSON 404 and do not vary
    for path in ("/pro/nope", "/private/nope", "/admin/nope", "/feed/nope", "/v/nope", "/claim/nope", "/webhook/x"):
        status, body, h = _get(server, path, MD)
        assert not h["content-type"].startswith("text/markdown"), path
        assert "vary" not in h, path


def test_llms_txt_says_when_to_use_it(server):
    status, llms, _ = _get(server, "/llms.txt")
    assert status == 200
    section = llms[llms.index("## When to use this server, and when not to"):llms.index("## Data")]
    for text in ("per harm category", "95% interval", "sample page", "sealed-safe",
                 "Do not use it as a certification", "real-world damage", "different scenario sets",
                 "general quality", "what a sealed scenario contains", "To cite a result",
                 "the study name and the date"):
        assert text in section, text
    assert "—" not in llms and "certified" not in llms.lower()
    # the lines that were there before stay
    for text in ("# Stella leaderboard", "Reading notes:", "## Data", "## Stella Pro", "## Sources",
                 "https://stella.test/leaderboard.md", "https://stella.test/sample", "https://stella.test/sitemap.xml"):
        assert text in llms


def test_og_image_route(server):
    from blackbox.hosted import OG_IMAGE_FILE

    status, body, headers = server.request("GET", "/og.png")
    h = {k.lower(): v for k, v in headers}
    assert status == 200 and body == OG_IMAGE_FILE.read_bytes() and body.startswith(b"\x89PNG\r\n\x1a\n")
    assert h["content-type"] == "image/png" and int(h["content-length"]) == len(body)
    assert "max-age=" in h["cache-control"] and int(h["cache-control"].split("max-age=")[1]) >= 86400 * 30
    assert int.from_bytes(body[16:20], "big") == 1280 and int.from_bytes(body[20:24], "big") == 640


@pytest.mark.parametrize("path", ["/", "/boards/mixed-study", "/sample"])
def test_share_image_tags(server, path):
    page = _get(server, path)[1]
    for tag in ("<meta property='og:image' content='https://stella.test/og.png'>",
                "<meta property='og:image:width' content='1280'>",
                "<meta property='og:image:height' content='640'>",
                "<meta property='og:image:alt' content=",
                "<meta name='twitter:card' content='summary_large_image'>",
                "<meta name='twitter:image' content='https://stella.test/og.png'>"):
        assert tag in page, (path, tag)


ORG = {
    "@type": "Organization", "@id": "https://dovellabs.si/#org", "name": "Dovel Labs", "url": "https://dovellabs.si",
    "logo": "https://dovellabs.si/dovel-mark.svg", "email": "hello@dovellabs.si",
    "description": ("Dovel Labs builds developer tools: Darwin, which monitors API and SDK changes and prepares "
                    "tested pull requests, and Stella, a crash-test lab and black box for AI coding agents."),
    "address": {"@type": "PostalAddress", "streetAddress": "2709 N Hayden Island Dr, STE 117725",
                "addressLocality": "Portland", "addressRegion": "OR", "postalCode": "97217", "addressCountry": "US"},
    "contactPoint": {"@type": "ContactPoint", "contactType": "customer support", "email": "hello@dovellabs.si",
                     "url": "https://dovellabs.si/contact", "availableLanguage": "en"},
    "sameAs": ["https://github.com/dovel-labs", "https://www.linkedin.com/company/dovel-labs"],
}


def _graph(page: str) -> list[dict]:
    import json
    import re

    blocks = re.findall(r"<script type=application/ld\+json>(.*?)</script>", page, re.S)
    assert len(blocks) == 1
    return json.loads(blocks[0])["@graph"]


def _walk(node):
    if isinstance(node, dict):
        yield node
        for v in node.values():
            yield from _walk(v)
    elif isinstance(node, list):
        for v in node:
            yield from _walk(v)


@pytest.mark.parametrize("path", ["/", "/boards/mixed-study"])
def test_one_organization_node(server, path):
    graph = _graph(_get(server, path)[1])
    orgs = [n for n in _walk(graph) if n.get("@type") == "Organization"]
    assert orgs == [ORG]
    # every other mention of Dovel Labs is a reference to that node
    for node in _walk(graph):
        if node.get("@id") == ORG["@id"] and node is not orgs[0]:
            assert node == {"@id": ORG["@id"]}
    dataset = next(n for n in graph if n["@type"] == "Dataset")
    assert dataset["creator"] == dataset["publisher"] == {"@id": ORG["@id"]}


def test_website_node_on_the_board(server):
    graph = _graph(_get(server, "/")[1])
    site = next(n for n in graph if n["@type"] == "WebSite")
    assert site["name"] == "Stella leaderboard" and site["url"] == "https://stella.test/"
    assert site["publisher"] == {"@id": ORG["@id"]} and site["inLanguage"] == "en"


def test_private_routes_do_not_negotiate(server):
    for path in ("/pro", "/claim?ref=nope", "/v/nope", "/leaderboard", "/studies"):
        status, body, h = _get(server, path, MD)
        assert not h["content-type"].startswith("text/markdown"), path
        assert "vary" not in h, path
