import re
from collections import Counter
from pathlib import Path

DECISIONS = Path(__file__).resolve().parent.parent / "docs" / "DECISIONS.md"
HEADING = re.compile(r"^## (D\d+(?:, amendment: [a-z ]+)?)(?:\. .+)?$", re.MULTILINE)
ROW = re.compile(r"^\| (D\d+(?:, amendment: [a-z ]+)?) \| \[.+\]\(#([a-z0-9-]+)\) \|$", re.MULTILINE)


def anchor(heading):
    return re.sub(r"[^a-z0-9 -]", "", heading.lower()).replace(" ", "-")


def headings():
    text = DECISIONS.read_text()
    return [(match.group(1), anchor(match.group(0)[3:])) for match in HEADING.finditer(text)]


def rows():
    return ROW.findall(DECISIONS.read_text())


def repeated(ids):
    return sorted(identifier for identifier, count in Counter(ids).items() if count > 1)


def test_decision_headings_are_unique():
    assert repeated(identifier for identifier, _ in headings()) == []


def test_index_ids_are_unique():
    assert repeated(identifier for identifier, _ in rows()) == []


def test_the_index_links_each_heading_by_its_id():
    assert sorted(rows()) == sorted(headings())
