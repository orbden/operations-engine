"""Table tests of the path canonicalisation and the static exemption of
bruteforce-guard. Run by tests/agent_library.rs with the agents directory as
argument."""
import re, sys, unittest, urllib.parse, posixpath, fnmatch
from pathlib import Path

agents_dir = Path(sys.argv.pop(1))
src = (agents_dir / "bruteforce-guard.sh").read_text()
ns = {"re": re, "urllib": urllib, "posixpath": posixpath, "fnmatch": fnmatch}
for name in ("STATIC_RE = ", "def path_of", "SCRIPT_RE = ", "def limit_matches"):
    start = src.index(name)
    end = src.index("\n\n\n", start) if name.startswith("def") else src.index("\n", start)
    exec(src[start:end], ns)

# The exact WordPress patterns of the engine's catalog (the guard matches what
# the engine wrote into the admin-paths header).
catalog = (agents_dir.parent.parent / "src/ingress/admin_paths.rs").read_text()
wordpress = catalog[catalog.index('kind: "wordpress"'):catalog.index('kind: "drupal"')]
quoted = lambda key: [x for m in re.findall(key + r": &\[([^\]]*)\]", wordpress) for x in re.findall(r'"([^"]*)"', m)]
LIMIT = {"domain": "a.test", "except": quoted("except"), "patterns": quoted("paths")}
assert "/wp-login.php/*" in LIMIT["patterns"] and "/wp-admin/*" in LIMIT["patterns"], LIMIT


class Paths(unittest.TestCase):
    def test_canonical(self):
        table = {
            "/wp-admin/../wp-login.php": "/wp-login.php",
            "/./wp-login.php": "/wp-login.php",
            "/%2e/wp-login.php": "/wp-login.php",
            "/wp-admin/%2e%2e/wp-login.php": "/wp-login.php",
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
            "http://host/wp-login.php": True,
            "https://host:8443/wp-login.php?x=1": True,
            "http://host/wp-admin/../wp-login.php/x.css": True,
            "/x#/../wp-login.php": True,
            "//wp-login.php": True,
            "http://host/wp-content/uploads/a.png": False,
            "http://host/": False,
            "/wp-login.php/x": True,
            "/wp-login.php/": True,
            "/wp-login.php%2fx": True,
            "/wp-login.php/%2e%2e/wp-login.php/y": True,
            "/WP-LOGIN.PHP/x.CSS": True,
            "/wp-login.php%252fx": False,
            "/wp-login.phpx": False,
            "/wp-content/themes/t/style.css": False,
            "/wp-content/uploads/a.png": False,
            "/wp-admin/admin-post.php": False,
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
