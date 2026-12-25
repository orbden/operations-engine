"""Table tests of the path canonicalisation and the static exemption of
bruteforce-guard. Run by tests/agent_library.rs with the agents directory as
argument."""
import re, sys, unittest, urllib.parse, posixpath, fnmatch
from pathlib import Path

src = (Path(sys.argv.pop(1)) / "bruteforce-guard.sh").read_text()
ns = {"re": re, "urllib": urllib, "posixpath": posixpath, "fnmatch": fnmatch}
for name in ("STATIC_RE = ", "def path_of", "SCRIPT_RE = ", "def limit_matches"):
    start = src.index(name)
    end = src.index("\n\n\n", start) if name.startswith("def") else src.index("\n", start)
    exec(src[start:end], ns)

LIMIT = {"domain": "a.test", "except": ["/wp-admin/admin-ajax.php"],
         "patterns": ["/wp-login.php*", "/wp-admin/*", "/wp-admin"]}


class Paths(unittest.TestCase):
    def test_canonical(self):
        table = {
            "/wp-admin/../wp-login.php": "/wp-login.php",
            "/./wp-login.php": "/wp-login.php",
            "/%2e/wp-login.php": "/wp-login.php",
            "/wp-admin/%2e%2e/wp-login.php": "/wp-login.php",
            "/wp-admin%2F..%2Fwp-login.php": "/wp-login.php",
            "//wp-login.php": "/wp-login.php",
            "/WP-Login.php?x=1#f": "/wp-login.php",
            "/wp-admin/": "/wp-admin/",
            "/wp-admin/.": "/wp-admin/",
            "/a/../../b": "/b",
            "": "/",
            "/": "/",
            "/%252e%252e/x": "/%2e%2e/x",
        }
        for uri, want in table.items():
            self.assertEqual(ns["path_of"](uri), want, uri)

    def test_matching(self):
        table = {
            "/wp-login.php": True,
            "/wp-login.php/x.css": True,
            "/wp-login.php/x.js": True,
            "/wp-admin/../wp-login.php": True,
            "/%2e/wp-login.php": True,
            "/wp-admin/x.php/y.png": True,
            "/wp-admin/load.css": False,
            "/wp-admin/css/a.css": False,
            "/wp-admin/admin-ajax.php": False,
            "/wp-admin/x/../admin-ajax.php": False,
            "/wp-admin/../index.php": False,
            "/other": False,
        }
        for uri, want in table.items():
            self.assertEqual(ns["limit_matches"](LIMIT, "a.test", uri), want, uri)
        self.assertFalse(ns["limit_matches"](LIMIT, "b.test", "/wp-login.php"))


unittest.main()
