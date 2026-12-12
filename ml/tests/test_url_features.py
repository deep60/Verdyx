"""URL and page features: fixed layout, the expected signals, and no crashes."""

import numpy as np
import pytest

from url_fixtures import login_page, obfuscated_page, phish_page, plain_page
from verdyx_ml.featureset import layout_hash
from verdyx_ml.url_features import (
    FEATURE_DIM,
    URL_FEATURES,
    blank_page,
    extract,
    is_brand_or_popular,
    page_indices,
    registered_domain,
)


def test_vector_has_fixed_length_and_no_page_means_nan():
    e = extract("http://paypal-secure-login.example-host.top/signin")
    assert e.vector.shape == (FEATURE_DIM,) and e.vector.dtype == np.float32
    assert not e.page_used
    assert np.isnan(e.vector[page_indices()]).all()


def test_phish_page_raises_form_and_brand_signals():
    e = extract("https://f005.backblazeb2.com/file/b/SignInPayPal.html", html=phish_page("paypal"))
    assert e.page_used
    assert e.raw["password_fields"] == 1
    assert e.raw["form_posts_offsite"] == 1
    assert e.raw["exfil_endpoint"] == 1  # api.telegram.org/bot
    assert e.raw["brand_in_title_not_host"] == 1
    assert e.raw["storage_host"] == 1


def test_brand_login_on_its_own_site_is_not_a_mismatch():
    e = extract("https://www.paypal.com/signin", html=login_page("paypal"))
    assert e.raw["brand_in_title_not_host"] == 0 and e.raw["form_posts_offsite"] == 0


def test_punycode_ip_and_redirect_hosts():
    assert extract("http://xn--pypal-4ve.com/").raw["punycode_host"] == 1
    assert extract("http://192.0.2.7/login").raw["ip_host"] == 1
    assert (
        extract(
            "http://a.example/", final_url="https://b.example/x", redirects=["http://a.example/"]
        ).raw["final_domain_differs"]
        == 1
    )


def test_obfuscation_is_counted():
    e = extract("https://e.org/", html=obfuscated_page())
    assert e.raw["atob"] == 1 and e.raw["eval"] == 1 and e.raw["long_base64"] >= 1


def test_plain_page_has_no_form_signals():
    e = extract("https://garden.example.org/notes/1", html=plain_page())
    assert e.raw["password_fields"] == 0 and e.raw["form_count"] == 0


@pytest.mark.parametrize(
    "html",
    [
        b"\xff\xfe\x00garbage" * 1000,
        "<div>" * 100_000,
        "<form><input type=password",
        "",
        "<html>" + "x" * 600_000,
        "<a href='http://[::1'>x</a><form action='http://[bad'>",
        "<!-- unclosed comment <script>",
    ],
)
def test_hostile_html_never_raises(html):
    e = extract("https://example.org/", html=html)
    assert e.vector.shape == (FEATURE_DIM,)


def test_malformed_urls_never_raise():
    for url in ["", "not a url", "http://", "https://[::1/x", "http://a..b/", "javascript:alert(1)"]:
        assert extract(url).vector.shape == (FEATURE_DIM,)


def test_html_beyond_512_kb_is_ignored():
    tail = "<input type=password>"
    assert extract("https://e.org/", html="a" * 600_000 + tail).raw["password_fields"] == 0


def test_layout_is_stable():
    assert layout_hash(URL_FEATURES) == layout_hash(URL_FEATURES)
    assert len(URL_FEATURES.infos()) == FEATURE_DIM
    assert URL_FEATURES.name == "url"


def test_blank_page_blanks_only_page_features():
    e = extract("https://www.paypal.com/signin", html=login_page("paypal"))
    b = blank_page(e.vector)
    assert np.isnan(b[page_indices()]).all()
    others = np.setdiff1d(np.arange(FEATURE_DIM), page_indices())
    np.testing.assert_array_equal(b[others], e.vector[others])
    assert not np.isnan(e.vector[page_indices()]).all()  # the original is untouched


def test_brand_or_popular_hosts():
    assert is_brand_or_popular("www.paypal.com")
    assert is_brand_or_popular("login.microsoftonline.com")
    assert is_brand_or_popular("www.wikipedia.org")
    assert not is_brand_or_popular("paypal-login.github.io")  # free hosting
    assert not is_brand_or_popular("f005.backblazeb2.com")  # storage, though popular
    assert not is_brand_or_popular("paypal-secure.example-host.top")


def test_registered_domain_is_offline_and_keeps_private_suffix_sites_apart():
    assert registered_domain("www.amazon.co.uk") == "amazon.co.uk"
    assert registered_domain("a.github.io") != registered_domain("b.github.io")
    assert registered_domain("192.0.2.7") == "192.0.2.7"


def test_explanations_name_hashed_title_words():
    e = extract("https://x.example/", html=phish_page("paypal"))
    infos = URL_FEATURES.infos()
    hashed = [i for i in infos if i.hashed is not None and e.vector[i.index] > 0]
    assert hashed
    assert any("paypal" in URL_FEATURES.describe(i, float(e.vector[i.index]), e.raw) for i in hashed)
