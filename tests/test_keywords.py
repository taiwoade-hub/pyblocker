import pytest

from app.blocker.keywords import is_adult_by_keyword


@pytest.mark.parametrize(
    "domain",
    [
        "pornhub.com",
        "free-xxx-videos.net",
        "sex-cams.org",
        "cdn.xvideos-cdn.com",
        "live-hentai.jp",
        "freesex.net",
        "casual-hookup-tonight.com",
        "free-porno.org",
    ],
)
def test_adult_keywords_blocked(domain):
    assert is_adult_by_keyword(domain)


@pytest.mark.parametrize(
    "domain",
    [
        "essex.ac.uk",
        "sussex.gov.uk",
        "middlesex.edu",
        "sextant.io",
        "google.com",
        "analytics.google.com",
        "bbc.co.uk",
        "search.brave.com",
        "github.com",
        "openlibrary.org",
        "goodreads.com",
        "gutenberg.org",
        "nakedwines.com",
    ],
)
def test_non_adult_keywords_allowed(domain):
    assert not is_adult_by_keyword(domain)
