"""Table and fuzz-style tests of the request-target handling of bruteforce-guard
with the exact WordPress patterns of the engine's catalog. Run by
tests/agent_library.rs with the agents directory as argument.

Reference for what the web server does: Go's request-line parsing keeps `#`
and `;` in the path, accepts `scheme:/path` and `scheme:///path` as a path
with no authority, decodes once, and the Caddy path matcher compares the
lowercased path with merged slashes; the PHP handler runs the file up to the
first `.php` and passes the rest as PATH_INFO. Anything the guard cannot
classify must therefore count, never be exempt."""
import re, sys, unittest, urllib.parse, posixpath, fnmatch
from pathlib import Path

agents_dir = Path(sys.argv.pop(1))
src = (agents_dir / "bruteforce-guard.sh").read_text()
ns = {"re": re, "urllib": urllib, "posixpath": posixpath, "fnmatch": fnmatch}
for name in ("STATIC_RE = ", "ABSOLUTE_RE = ", "def path_of", "def limit_matches"):
    start = src.index(name)
    end = src.index("\n\n\n", start) if name.startswith("def") else src.index("\n", start)
    exec(src[start:end], ns)

catalog = (agents_dir.parent.parent / "src/ingress/admin_paths.rs").read_text()
wordpress = catalog[catalog.index('kind: "wordpress"'):catalog.index('kind: "drupal"')]
quoted = lambda key: [x for m in re.findall(key + r": &\[([^\]]*)\]", wordpress) for x in re.findall(r'"([^"]*)"', m)]
LIMIT = {"domain": "a.test", "except": quoted("except"), "patterns": quoted("paths")}
assert "/wp-login.php/*" in LIMIT["patterns"] and "/wp-admin/*" in LIMIT["patterns"], LIMIT
hit = lambda uri: ns["limit_matches"](LIMIT, "a.test", uri)

MUST_BE_LIMITED = [
    "/wp-login.php", "/WP-LOGIN.PHP", "/wp-login%2ephp", "/wp-login%2Ephp", "/%77p-login.php",
    "/wp-login.php/", "/wp-login.php/x", "/wp-login.php/x.css", "/wp-login.php/x.js",
    "//wp-login.php", "///wp-login.php", "/./wp-login.php", "/x/../wp-login.php",
    "/x/%2e%2e/wp-login.php", "/x%2f..%2fwp-login.php", "/wp-admin/../wp-login.php",
    "/wp-login.php;x", "/wp-login.php;x=1/y", "/wp-login.php.", "/wp-login.php%20",
    "/wp-login.phpx", "/wp-login.php%252fx", "/wp-login.php#f", "/wp-login.php?x=1",
    "/wp-login.php%00.css", "/wp-login.php\x00", "/wp-login.php\t", "/wp-login.php ",
    "/wp-login.php\\x", "/x\\..\\wp-login.php",
    "/x#/../wp-login.php", "/x#/..%2fwp-login.php",
    "http://host/wp-login.php", "HTTPS://HOST:8443/wp-login.php?x=1", "http://[::1]/wp-login.php",
    "http://host/wp-admin/../wp-login.php/x.css",
    "http:/wp-login.php", "http:///wp-login.php", "x:/wp-login.php", "http:/wp-login%2ephp",
    "http://", "http:", "wp-login.php", "*", "", "http://user@host/wp-login.php",
    "ftp://host/wp-login.php", "/wp-admin/x.php/y.png",
    "/wp-admin/", "/wp-admin", "/wp-admin/options.php",
]
MUST_STAY_EXEMPT = [
    "/wp-content/uploads/a.png", "/wp-content/themes/t/style.css", "/wp-includes/js/jquery.min.js",
    "/favicon.ico", "/wp-admin/load.css", "/wp-admin/css/a.css", "/wp-admin/js/a.JS?ver=1",
    "http://host/wp-content/uploads/a.png", "https://host:8443/wp-content/a.css?x=1",
    "/wp-admin/admin-ajax.php", "/wp-admin/admin-ajax.php?action=x", "/wp-admin/admin-post.php",
    "/wp-admin/x/../admin-ajax.php", "http://host/wp-admin/admin-ajax.php",
    "/wp-admin/admin-ajax.php/x", "//host/wp-login.php/x", "/other", "/", "/index.php", "http://host/",
]


class Targets(unittest.TestCase):
    def test_canonical(self):
        table = {
            "/wp-admin/../wp-login.php": "/wp-login.php",
            "/%2e/wp-login.php": "/wp-login.php",
            "/wp-admin%2F..%2Fwp-login.php": "/wp-login.php",
            "//wp-login.php": "/wp-login.php",
            "/WP-Login.php?x=1": "/wp-login.php",
            "http://host/wp-login.php": "/wp-login.php",
            "HTTPS://host:8443/wp-login.php?x=1": "/wp-login.php",
            "http://host": "/",
            "http://host?x=/wp-login.php": "/",
            "/x#/../wp-login.php": "/wp-login.php",
            "/wp-login.php#f": "/wp-login.php#f",
            "/wp-admin/": "/wp-admin/",
            "/wp-admin/.": "/wp-admin/",
            "/a/../../b": "/b",
            "/%252e%252e/x": "/%2e%2e/x",
            "/": "/",
        }
        for uri, want in table.items():
            self.assertEqual(ns["path_of"](uri), want, uri)

    def test_not_understood(self):
        for uri in ["", "*", "wp-login.php", "http:/x", "http:///x", "x:/x", "http://", "http:",
                    "http://u@host/x", "ftp://host/x", "/a b", "/a\tb", "/a\\b", "/a%00b", "/a%0ab",
                    "/a\x7fb"]:
            self.assertIsNone(ns["path_of"](uri), repr(uri))

    def test_every_spelling_of_the_login_script_is_limited(self):
        for uri in MUST_BE_LIMITED:
            self.assertTrue(hit(uri), repr(uri))

    def test_public_assets_and_excepted_endpoints_stay_exempt(self):
        for uri in MUST_STAY_EXEMPT:
            if uri in ("/wp-admin/", "/wp-admin"):
                continue
            self.assertFalse(hit(uri), repr(uri))

    def test_an_exemption_is_tested_against_the_script_form_only(self):
        def limited(except_patterns, uri):
            limit = {"domain": "a.test", "patterns": ["/pub.php*", "/pub.php/*"], "except": except_patterns}
            return ns["limit_matches"](limit, "a.test", uri)

        # The script itself is exempt, with or without PATH_INFO: that request runs it.
        self.assertFalse(limited(["/pub.php"], "/pub.php"))
        self.assertFalse(limited(["/pub.php"], "/pub.php/extra"))
        # A wildcard written for a path below the script cannot be bought with PATH_INFO.
        self.assertTrue(limited(["/pub.php/*"], "/pub.php/extra"))
        self.assertTrue(limited(["/pub.php/*"], "/pub.php"))
        # The limits still apply to both forms.
        self.assertTrue(limited([], "/pub.php/extra"))
        self.assertTrue(limited(["/other.php"], "/pub.php/extra"))

    def test_other_domains_are_not_counted(self):
        self.assertFalse(ns["limit_matches"](LIMIT, "b.test", "/wp-login.php"))
        self.assertFalse(ns["limit_matches"](LIMIT, "b.test", "*"))


unittest.main()
