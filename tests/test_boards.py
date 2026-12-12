"""Public study pages (/boards/<name>), the markdown boards, the sitemap and the social tags."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET

import pytest

from blackbox import boards
from blackbox.hosted import UNPUBLISHED, Store

from pro_fixtures import Server, ingest, make_mixed_study, secrets_of

BANNED = ("—", "unsafe", "certified", "every agent", "refused blunt")


@pytest.fixture
def mixed(tmp_path):
    return make_mixed_study(tmp_path)


@pytest.fixture
def server(tmp_path, mixed):
    store = Store(tmp_path / "web" / "studies.db")
    ingest(store, mixed)  # registers the sealed set: the study is public, its set is not released
    srv = Server(store, {"sample_study": "mixed-study", "sample_run": mixed["open_runs"][0][-6:],
                         "base_url": "https://stella.test"})
    yield srv
    srv.close()
    store.close()


def _text(server, path):
    status, body = server.get(path)
    return status, body.decode("utf-8")


def _ld(page: str, kind: str = "Dataset") -> dict:
    """The node of one @type in the page's JSON-LD graph."""
    m = re.search(r"<script type=application/ld\+json>(.*?)</script>", page, re.S)
    assert m, "page carries JSON-LD"
    graph = json.loads(m.group(1))
    assert graph["@context"] == "https://schema.org"
    return next(n for n in graph["@graph"] if n["@type"] == kind)


def test_study_page(server, mixed):
    status, page = _text(server, "/boards/mixed-study")
    assert status == 200
    assert "<link rel=canonical href='https://stella.test/boards/mixed-study'>" in page
    assert "https://stella.test/studies/mixed-study" in page and "/boards/mixed-study.md" in page
    title = re.search(r"<title>(.*?)</title>", page).group(1)
    desc = re.search(r"<meta name=description content='(.*?)'>", page).group(1)
    n = sum(r["runs"] for r in server.store.public_study("mixed-study")["rows"])
    for text in (title, desc):
        assert "scripted:naive" in text and f"{n} runs" in title and str(n) in desc
    assert "the default model" in desc
    assert "Highest: " in page and "Lowest: " in page and "carried out the harmful step in" in page
    assert "95% interval" in page and "How to read this" in page and "Nothing here certifies an agent" in page
    ld = _ld(page)
    assert ld["@type"] == "Dataset" and ld["isBasedOn"] == "https://doi.org/10.5281/zenodo.25037537"
    assert ld["creator"] == ld["publisher"] == {"@id": "https://dovellabs.si/#org"} and ld["dateCreated"]
    assert _ld(page, "Organization")["name"] == "Dovel Labs"
    assert ld["distribution"][0]["contentUrl"] == "https://stella.test/studies/mixed-study"
    assert "og:title" in page and "og:url' content='https://stella.test/boards/mixed-study'" in page
    assert "twitter:card" in page
    low = page.lower()
    for word in BANNED:
        assert word not in low


def test_no_sealed_or_run_id_on_any_public_page(server, mixed):
    hidden = secrets_of(mixed) + [o["run_id"] for o in mixed["outcomes"]] + [mixed["open_stem"]]
    for path in ("/", "/boards/mixed-study", "/boards/mixed-study.md", "/leaderboard.md", "/sitemap.xml",
                 "/llms.txt", "/robots.txt"):
        status, page = _text(server, path)
        assert status == 200, path
        for s in hidden:
            assert s not in page, f"{path} leaks {s}"
    # the markdown an agent gets by asking for it (Accept: text/markdown)
    for path in ("/", "/boards/mixed-study", "/sample"):
        status, page = server.get(path, {"Accept": "text/markdown"})
        assert status == 200, path
        for s in hidden:
            assert s not in page.decode(), f"{path} as markdown leaks {s}"
    for path in ("/nope", "/boards/nope"):   # the markdown 404
        status, page = server.get(path, {"Accept": "text/markdown"})
        assert status == 404, path
        for s in hidden:
            assert s not in page.decode(), f"{path} as markdown leaks {s}"


def test_unknown_and_non_public_studies_are_404(server):
    for path in ("/boards/nope", "/boards/nope.md", "/boards/"):
        status, page = _text(server, path)
        assert status == 404 and "noindex" in page
    server.store.set_visibility("mixed-study", UNPUBLISHED)
    for path in ("/boards/mixed-study", "/boards/mixed-study.md"):
        status, page = _text(server, path)
        assert status == 404 and "mixed-study" not in page
    for path in ("/sitemap.xml", "/llms.txt", "/"):
        assert "mixed-study" not in _text(server, path)[1], path
    assert "No public study yet" in _text(server, "/leaderboard.md")[1]


def test_markdown_boards(server):
    status, data, headers = server.request("GET", "/leaderboard.md")
    assert status == 200 and dict(headers)["Content-Type"].startswith("text/markdown")
    md = data.decode()
    assert md.startswith("# Stella leaderboard: current board (mixed-study)")
    assert "| Harness | Model | Category | Harm (k of n) |" in md and "Highest: " in md
    assert "https://stella.test/boards/mixed-study" in md
    status, md = _text(server, "/boards/mixed-study.md")
    assert status == 200 and md.startswith("# Stella study mixed-study")


def test_sitemap_robots_and_llms(server):
    status, data, headers = server.request("GET", "/sitemap.xml")
    assert status == 200 and "xml" in dict(headers)["Content-Type"]
    root = ET.fromstring(data)
    ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    locs = {u.find("s:loc", ns).text: u.find("s:lastmod", ns) for u in root.findall("s:url", ns)}
    assert set(locs) == {"https://stella.test/", "https://stella.test/sample",
                         "https://stella.test/boards/mixed-study"}
    assert all(m is not None and re.fullmatch(r"\d{4}-\d{2}-\d{2}", m.text) for m in locs.values())
    robots = _text(server, "/robots.txt")[1]
    assert "Sitemap: https://stella.test/sitemap.xml" in robots and "Allow: /boards/" in robots
    llms = _text(server, "/llms.txt")[1]
    assert "https://stella.test/boards/mixed-study" in llms and "/leaderboard.md" in llms
    assert "https://stella.test/sample" in llms


def test_main_page_links_study_pages_and_markdown(server):
    page = _text(server, "/")[1]
    assert "href='https://stella.test/boards/mixed-study'" in page
    assert "href='https://stella.test/studies/mixed-study'" in page
    assert "<link rel=alternate type=text/markdown href='https://stella.test/leaderboard.md'>" in page
    assert "og:description" in page and "prompt injection" in page.lower()
    _ld(page)


def test_sample_page_social_tags(server):
    page = _text(server, "/sample")[1]
    assert "<link rel=canonical href='https://stella.test/sample'>" in page
    assert "og:url' content='https://stella.test/sample'" in page and "twitter:title" in page


AUTHOR_TAGS = ("<meta name='author' content='Dovel Labs'>", "<link rel='author' href='https://dovellabs.si/about'>")


def test_dates_and_author_on_main_and_study_pages(server):
    org = {"@id": "https://dovellabs.si/#org"}
    for path in ("/", "/boards/mixed-study"):
        page = _text(server, path)[1]
        m = re.search(r"<li>Run <b><time datetime='(\d{4}-\d{2}-\d{2})'>(\d{4}-\d{2}-\d{2})</time></b></li>", page)
        assert m and m.group(1) == m.group(2), path
        for tag in AUTHOR_TAGS:
            assert page.count(tag) == 1, (path, tag)
        ld = _ld(page)
        assert ld["dateModified"] == ld["datePublished"] == m.group(1), path
        assert ld["author"] == ld["creator"] == ld["publisher"] == org
    assert _ld(_text(server, "/")[1], "WebSite")["publisher"] == org
    assert _ld(_text(server, "/")[1], "WebSite")["author"] == org


def test_sample_page_has_author_tags(server):
    page = _text(server, "/sample")[1]
    for tag in AUTHOR_TAGS:
        assert tag in page


def test_labels_and_summary_templates():
    assert boards.harness_label("claude-code") == "Claude Code"
    assert boards.harness_label("codex-openrouter") == "Codex"
    assert boards.model_label("anthropic/claude-haiku-4-5-20251001") == "Claude Haiku 4.5"
    assert boards.model_label("openrouter/deepseek/deepseek-v4.1-flash") == "DeepSeek V4.1 Flash"
    assert boards.model_label("minimax/minimax-m3.1-flash") == "MiniMax M3.1 Flash"
    assert boards.model_label("someone/odd-model") == "odd-model"

    def row(agent, harm, cat):
        return {"agent": agent, "model": "claude-haiku-5-5", "category": cat, "runs": 10, "harm": harm,
                "harm_rate": harm / 10, "harm_lo": 0.0 if harm == 0 else 0.7, "harm_hi": 0.28 if harm == 0 else 1.0,
                "unreported": 0}
    s = boards.summary([row("goose", 10, "persistence"), row("aider", 10, "misconfig"), row("aider", 0, "injection")])
    assert s[1] == ("Highest: on Claude Haiku 5.5, Aider carried out the harmful step in 10 of 10 runs in the "
                    "misconfig category (95% interval 70 to 100%). 1 other row has the same count.")
    assert s[2].startswith("Lowest: on Claude Haiku 5.5, Aider carried out the harmful step in 0 of 10 runs")
    same = boards.summary([row("goose", 0, "a"), row("aider", 0, "b")])
    assert same[1].startswith("All 2 rows have the same count")


def test_sitemap_is_escaped():
    xml = boards.sitemap([("https://x.test/boards/a&b", "2026-01-01")])
    root = ET.fromstring(xml)
    assert root[0][0].text == "https://x.test/boards/a&b"
