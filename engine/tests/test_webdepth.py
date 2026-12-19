"""Parser tests for the stage-3 web-depth checks (no network)."""

from networktools import webdepth


def test_murmur3_known_vectors():
    # well-known MurmurHash3 x86 32-bit values
    assert webdepth.murmur3_32(b"") == 0
    assert webdepth.murmur3_32(b"hello") == 613153351


def test_favicon_hash_stable():
    icon = b"\x00\x01" * 200
    h = webdepth.favicon_hash(icon)
    assert isinstance(h, int)
    assert webdepth.favicon_hash(icon) == h  # deterministic


def test_detect_tech_headers_and_body():
    tech = webdepth.detect_tech({"server": "nginx/1.25", "x-powered-by": "PHP/8.2"}, b"<html>wp-content/themes</html>")
    assert "nginx/1.25" in tech and "PHP/8.2" in tech and "WordPress" in tech


def test_detect_tech_generator():
    tech = webdepth.detect_tech({}, b'<meta name="generator" content="Drupal 10 (https://drupal.org)">')
    assert any("Drupal" in t for t in tech)


def test_parse_cookies_flags():
    c = webdepth.parse_cookies("sid=abc; Path=/; Secure; HttpOnly; SameSite=Strict, tracker=1; Path=/")
    by = {x["name"]: x for x in c}
    assert by["sid"]["secure"] and by["sid"]["httponly"] and by["sid"]["samesite"] == "strict"
    assert not by["tracker"]["secure"] and not by["tracker"]["httponly"]


def test_classify_cors():
    assert webdepth.classify_cors({"access-control-allow-origin": "*"}, "https://x")["risk"] == "open to any origin"
    out = webdepth.classify_cors({"access-control-allow-origin": "https://x",
                                  "access-control-allow-credentials": "true"}, "https://x")
    assert "reflects arbitrary origin with credentials" == out["risk"]
    assert webdepth.classify_cors({}, "https://x") is None


def test_classify_methods():
    out = webdepth.classify_methods("GET, POST, PUT, TRACE, OPTIONS")
    assert out["risky"] == ["PUT", "TRACE"]
    assert webdepth.classify_methods("") is None


def test_sensitive_list_nonempty():
    assert "/.git/config" in webdepth.SENSITIVE_FILES and "/.env" in webdepth.SENSITIVE_FILES
