"""Tests of the notices generator: python3 -m unittest discover -s tools/notices

cargo and rustc are stand-ins that print a small graph, so the tests need no
toolchain and no network.
"""

import contextlib
import io
import gzip
import json
import os
import re
import stat
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import notices  # noqa: E402

MIT = """Copyright (c) 2020 Ada Example

Permission is hereby granted, free of charge, to any person obtaining a copy, to deal in the Software
without restriction
"""

BSD = """Redistribution and use in source and binary forms, with or without
modification, are permitted. The name of the author may not be used to
endorse or promote products."""

COPYRIGHT_LIBRARY = """<h2 id="longer-version">Longer version</h2><p>Kept by their contributors.</p>
<h2 id="out-of-tree-dependencies">Out-of-tree dependencies</h2>
<h3>📦 hashbrown-0.1.0</h3><p><b>Authors:</b> Bea &#60;b@example.org&#62;</p><p><b>License:</b> MIT</p>
<details><summary><code>LICENSE-MIT</code></summary>
<pre>
Copyright (c) 2016 Bea Example
Permission is hereby granted, free of charge
</pre></details>"""

CARGO = """#!{python}
import json, sys
here = {here!r}
if sys.argv[1] == "metadata":
    sys.stdout.write(open(here + "/metadata.json").read())
elif sys.argv[1] == "tree":
    sys.stdout.write(open(here + "/tree.txt").read())
else:
    sys.exit("unexpected " + repr(sys.argv))
"""

RUSTC = """#!{python}
import sys
if sys.argv[1:] == ["--print", "sysroot"]:
    print({here!r} + "/sysroot")
elif sys.argv[1] == "-vV":
    print("rustc 1.99.0\\nhost: x86_64-unknown-linux-gnu")
else:
    print("rustc 1.99.0 (abc 2026-01-01)")
"""


def varint(value):
    out = b""
    while True:
        value, low = value >> 7, value & 0x7F
        out += bytes([low | (0x80 if value else 0)])
        if not value:
            return out


def field(number, payload):
    return varint(number << 3 | 2) + varint(len(payload)) + payload


class Workspace(unittest.TestCase):
    """A product with stand-in crates."""

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()
        self.packages, self.lines = [], []
        self.bin = self.root / "bin"
        self.bin.mkdir()
        page = self.root / "sysroot" / "share" / "doc" / "rust" / "COPYRIGHT-library.html"
        page.parent.mkdir(parents=True)
        page.write_text(COPYRIGHT_LIBRARY, encoding="utf-8")
        for name, text in (("cargo", CARGO), ("rustc", RUSTC)):
            path = self.bin / name
            path.write_text(text.format(python=sys.executable, here=str(self.root)))
            path.chmod(path.stat().st_mode | stat.S_IXUSR)
        path = os.environ["PATH"]
        os.environ["PATH"] = f"{self.bin}{os.pathsep}{path}"
        self.addCleanup(os.environ.__setitem__, "PATH", path)
        os.environ["SOURCE_DATE_EPOCH"] = "1767225600"
        self.addCleanup(os.environ.pop, "SOURCE_DATE_EPOCH")
        self.known = {
            "first_party": ["app"],
            "forks": {},
            "native_crates": {},
            "crates": {},
            "source_licenses": ["MPL-2.0"],
            "source_available_from": {},
            "components": [],
            "notices": [],
        }
        self.crate("app", depth=0, source=None, license="Apache-2.0", files={})
        (self.root / "app" / "Cargo.lock").write_text(
            '[[package]]\nname = "plain"\nversion = "1.0.0"\nsource = "registry"\nchecksum = "' + "ab" * 32 + '"\n'
        )

    def crate(self, name, depth=1, source="registry+x", files=None, macro=False, repeated=False, **fields):
        directory = self.root / name
        directory.mkdir(exist_ok=True)
        (directory / "Cargo.toml").write_text("")
        for path, text in ({"LICENSE": MIT} if files is None else files).items():
            (directory / path).parent.mkdir(parents=True, exist_ok=True)
            (directory / path).write_text(text)
        self.packages.append(
            {
                "name": name,
                "version": "1.0.0",
                "source": source,
                "license": "MIT",
                "authors": [],
                "links": None,
                "dependencies": [],
                "manifest_path": str(directory / "Cargo.toml"),
                "targets": [{"kind": ["proc-macro" if macro else "lib"]}],
                **fields,
            }
        )
        place = f" ({directory})" if source is None else ""
        self.lines.append(f"{depth}{name} v1.0.0{place}{' (proc-macro)' if macro else ''}")

    def generate(self, *options):
        (self.root / "metadata.json").write_text(
            json.dumps({"packages": self.packages, "workspace_root": str(self.root / "app")})
        )
        (self.root / "tree.txt").write_text("\n".join(self.lines) + "\n")
        lists = self.root / "lists"
        lists.mkdir(exist_ok=True)
        (lists / "components.json").write_text(json.dumps(self.known))
        if not (lists / "texts").exists():
            (lists / "texts").symlink_to(HERE / "texts")
        original, notices.Known = notices.Known, lambda: original(lists)
        out, err = io.StringIO(), io.StringIO()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                status = notices.main(
                    ["generate", "--product", "Test Product", "--version", "9.9.9"]
                    + ["--crate", str(self.root / "app"), "--target", "x86_64-unknown-linux-gnu"]
                    + ["--notices", str(self.root / "out.txt"), "--sbom", str(self.root / "out.json"), *options]
                )
        finally:
            notices.Known = original
        self.status, self.errors = status, err.getvalue()
        if status:
            return None
        self.text = (self.root / "out.txt").read_text(encoding="utf-8")
        self.sbom = json.loads((self.root / "out.json").read_text(encoding="utf-8"))
        return self.text

    def refuses(self, fragment, *options):
        self.assertIsNone(self.generate(*options), "the generator accepted it")
        self.assertIn(fragment, self.errors)

    def entry(self, name):
        return next(c for c in self.sbom["components"] if c["name"] == name)


class Crates(Workspace):
    def test_a_component_comes_with_its_licence_its_text_and_its_source(self):
        self.crate("plain", repository="https://github.com/example/plain")
        text = self.generate()
        self.assertTrue(text.startswith("Third-party notices for Test Product 9.9.9\n"))
        self.assertIn("plain 1.0.0: MIT [", text)
        self.assertIn("https://github.com/example/plain", text)
        self.assertIn("Copyright (c) 2020 Ada Example", text)
        self.assertIn("Rust standard library 1.99.0", text)
        self.assertIn("Copyright (c) 2016 Bea Example", text)
        entry = self.entry("plain")
        self.assertEqual(entry["purl"], "pkg:cargo/plain@1.0.0")
        self.assertEqual(entry["licenses"], [{"license": {"id": "MIT"}}])
        self.assertEqual(entry["hashes"], [{"alg": "SHA-256", "content": "ab" * 32}])
        self.assertEqual(entry["scope"], "required")

    def test_our_own_crates_are_in_the_sbom_and_not_in_the_notices(self):
        self.crate("plain")
        self.known["first_party"].append("lib")
        self.crate("lib", source="git+https://github.com/edamametechnologies/lib?branch=main#abc", files={})
        text = self.generate()
        self.assertNotIn("\nlib 1.0.0", text)
        address = "git%2Bhttps%3A%2F%2Fgithub.com%2Fedamametechnologies%2Flib%40abc"
        self.assertEqual(self.entry("lib")["purl"], f"pkg:cargo/lib@1.0.0?vcs_url={address}")
        self.assertNotIn("\napp 1.0.0", text)
        self.assertEqual(self.entry("app")["licenses"], [{"expression": "Apache-2.0"}])
        self.assertNotIn("purl", self.entry("app"))
        self.packages[0]["license"] = "LicenseRef-EDAMAME"
        self.generate()
        self.assertEqual(self.entry("app")["licenses"], [{"expression": "LicenseRef-EDAMAME"}])
        self.packages[0]["license"] = None
        self.generate()
        self.assertNotIn("licenses", self.entry("app"))

    def test_the_same_commit_gives_the_same_files(self):
        self.crate("plain")
        first = self.generate(), json.dumps(self.sbom)
        second = self.generate(), json.dumps(self.sbom)
        self.assertEqual(first, second)
        self.assertEqual(self.sbom["metadata"]["timestamp"], "2026-01-01T00:00:00Z")

    def test_a_licence_without_a_known_text_is_refused(self):
        self.crate("odd", license="Example-1.0")
        self.refuses("unknown licence 'Example-1.0'")

    def test_a_crate_without_a_licence_is_refused(self):
        self.crate("odd", license=None)
        self.refuses("crate odd 1.0.0 declares no licence")

    def test_a_crate_without_a_licence_file_gets_the_standard_text_and_its_authors(self):
        self.crate("bare", files={"README.md": "x"}, authors=["Cy Example"])
        text = self.generate()
        self.assertIn("    Authors: Cy Example", text)
        self.assertIn("bare 1.0.0 (standard text of MIT)", text)

    def test_a_crate_without_a_licence_file_or_an_author_is_refused_until_its_notice_is_listed(self):
        self.crate("bare", files={})
        self.refuses("crate bare 1.0.0 has no licence file and names no author")
        self.known["crates"]["ba*"] = {"copyright": ["Copyright (c) 2019 Di Example"]}
        self.assertIn("    Copyright (c) 2019 Di Example", self.generate())

    def test_a_notice_file_alone_is_not_a_licence_text(self):
        self.crate("bare", files={"NOTICE": "Made by Example.\n"}, authors=["Cy Example"])
        text = self.generate()
        self.assertIn("Made by Example.", text)
        self.assertIn("(standard text of MIT)", text)

    def test_a_licence_file_with_an_unusual_name_is_read(self):
        other = "Copyright (c) 2013 Bea Router\n\n" + BSD
        for name in ("LICENSE.router", "LICENSE-BSD-3.0", "THIRD_PARTY", "ACKNOWLEDGEMENTS.md"):
            with self.subTest(name):
                self.packages, self.lines = self.packages[:1], self.lines[:1]
                directory = "named-" + name.lower().replace(".", "-")
                files = {"LICENSE": MIT, name: other, "licenses.rs": "Copyright (c) 1999 Nobody"}
                self.crate(directory, license="MIT AND BSD-3-Clause", files=files)
                text = self.generate()
                self.assertIn("Copyright (c) 2013 Bea Router", text)
                self.assertNotIn("Nobody", text)

    def test_the_licence_of_a_part_is_not_the_licence_of_the_crate(self):
        files = {"sdk/LICENSE": "Copyright (c) 2012 The Sdk Authors\n\n" + BSD}
        self.crate("wraps", license="MIT OR Apache-2.0", authors=["Ada Example"], files=files)
        text = self.generate()
        for expected in (
            "The Sdk Authors",
            "Authors: Ada Example",
            "standard text of MIT",
            "standard text of Apache-2.0",
        ):
            self.assertIn(expected, text)

    def test_one_text_for_two_licences_that_apply_together_is_refused_until_the_other_is_listed(self):
        self.crate("both", license="MIT AND BSD-3-Clause", authors=["Ada Example"])
        self.refuses("no file of it has the text of BSD-3-Clause")
        self.known["crates"]["both"] = {"copyright": ["Copyright (c) 2013 Bea Router"]}
        text = self.generate()
        self.assertIn("Copyright (c) 2013 Bea Router", text)
        self.assertIn("standard text of BSD-3-Clause", text)
        self.assertNotIn("standard text of MIT", text)

    def test_the_licence_of_a_part_that_we_do_not_ship_is_left_out_while_it_is_there(self):
        self.crate("tools", files={"LICENSE": MIT, "tools/COPYING.GPL": "GNU GENERAL PUBLIC LICENSE\n"})
        self.assertIn("GNU GENERAL PUBLIC LICENSE", self.generate())
        self.known["crates"]["tools"] = {"not_in_the_product": {"tools/COPYING.GPL": "the command line tools"}}
        self.assertNotIn("GNU GENERAL PUBLIC LICENSE", self.generate())
        self.known["crates"]["tools"]["not_in_the_product"]["tools/COPYING"] = "gone"
        self.refuses("crate tools 1.0.0 has no tools/COPYING:")

    def test_the_licences_in_the_comments_of_the_sources_are_read(self):
        taken = "// Copyright {} Bea Queue. All rights reserved.\n//\n" + "".join(
            f"// {line}\n" for line in BSD.split("\n")
        )
        block = (
            "/* A note.\n * Copyright (C) 1993 by Example Microsystems.\n * Permission to use, copy, modify this\n */\n"
        )
        files = {
            "LICENSE": MIT,
            "src/a.rs": taken.format(2010) + "fn a() {}\n",
            "src/b.rs": "use a;\n" + taken.format(2011),
            "src/c.c": "int c;\n" + block,
            "src/own.rs": "".join(f"// {line}\n" for line in MIT.split("\n")),
            "src/mention.rs": "// Copyright 2001 Somebody. See the LICENSE file.\n",
            "tests/t.rs": taken.format(1999),
        }
        self.crate("copies", files=files)
        text = self.generate()
        self.assertIn("Copyright 2010 Bea Queue. All rights reserved.\nCopyright 2011 Bea Queue.", text)
        self.assertIn("copies 1.0.0 (in src/a.rs and 1 more)", text)
        self.assertIn("A note.\nCopyright (C) 1993 by Example Microsystems.\nPermission to use", text)
        self.assertEqual(text.count("Redistribution and use in source"), 1)
        for absent in ("src/own.rs", "Somebody", "1999"):
            self.assertNotIn(absent, text)
        self.assertIn("Copyright 2010 Bea Queue. All rights reserved.", self.entry("copies")["copyright"])

    def test_the_licence_files_of_bundled_sources_are_read(self):
        self.crate("sys", files={"LICENSE": MIT, "vendor/lib/COPYING": "Copyright (c) 1999 Bundled Example\n"})
        self.assertIn("Copyright (c) 1999 Bundled Example", self.generate())

    def test_a_native_library_is_refused_until_it_is_declared(self):
        self.crate("sys", links="native")
        self.refuses("crate sys 1.0.0 links the native library 'native'")
        self.known["native_crates"]["sys"] = "bundles nothing"
        self.assertIsNotNone(self.generate())

    def test_a_repository_of_ours_is_refused_until_it_is_ours_or_a_fork(self):
        self.crate("copy", source="git+https://github.com/edamametechnologies/copy?branch=main#abc")
        self.refuses("crate copy 1.0.0 is in a repository of ours")
        self.known["forks"]["copy"] = {"upstream": "https://github.com/example/copy", "by": "Example"}
        text = self.generate()
        self.assertIn("copy of https://github.com/example/copy (Example) with our changes", text)
        self.assertIn("https://github.com/edamametechnologies/copy", text)

    def test_the_source_of_an_mpl_component_is_named(self):
        self.crate("weak", license="MPL-2.0")
        self.refuses("weak 1.0.0 is under MPL-2.0")
        self.known["source_available_from"]["weak"] = "https://github.com/example/weak"
        offer = self.generate().split("3. Source code")[-1]
        self.assertIn("https://static.crates.io/crates/weak/weak-1.0.0.crate", offer)
        self.assertIn("https://github.com/example/weak", offer)

    def test_an_alternative_to_the_mpl_needs_no_source(self):
        self.crate("either", license="MPL-2.0 OR MIT")
        self.assertIn("No component of this product asks for it.", self.generate())

    def test_what_only_a_macro_needs_is_marked_as_not_in_the_product(self):
        self.crate("derive", macro=True)
        self.crate("parser", depth=2)
        self.crate("plain")
        text = self.generate()
        self.assertEqual(self.entry("parser")["scope"], "excluded")
        self.assertEqual(self.entry("derive")["scope"], "excluded")
        self.assertEqual(self.entry("plain")["scope"], "required")
        self.assertEqual(text.count("used by the compiler during the build"), 2)

    def test_what_a_macro_and_the_product_need_is_in_the_product(self):
        self.crate("derive", macro=True)
        self.crate("shared", depth=2)
        self.lines.append("1shared v1.0.0 (*)")
        self.generate()
        self.assertEqual(self.entry("shared")["scope"], "required")

    def test_the_dependencies_name_components_of_the_file(self):
        self.crate("plain")
        self.crate("inner", depth=2)
        self.generate()
        refs = {c["bom-ref"] for c in self.sbom["components"]} | {self.sbom["metadata"]["component"]["bom-ref"]}
        edges = {d["ref"]: d["dependsOn"] for d in self.sbom["dependencies"]}
        self.assertEqual(edges["pkg:cargo/plain@1.0.0"], ["pkg:cargo/inner@1.0.0"])
        for ref, children in edges.items():
            self.assertLessEqual({ref, *children}, refs)

    def test_an_expected_component_that_is_gone_is_refused(self):
        self.refuses("plain is expected in this product and is not there", "--expect", "plain")

    def test_a_toolchain_without_its_notices_is_refused(self):
        (self.root / "sysroot" / "share" / "doc" / "rust" / "COPYRIGHT-library.html").unlink()
        self.refuses("the notices of the standard library are missing")

    def test_a_cargo_that_fails_or_says_nothing_is_refused(self):
        self.crate("plain")
        cargo = self.bin / "cargo"
        works = cargo.read_text()
        tree = 'elif sys.argv[1] == "tree":'
        cargo.write_text(works.replace(tree, tree + '\n    sys.exit("no network")'))
        self.refuses("no network")
        cargo.write_text(works.replace('"/tree.txt").read()', '"/tree.txt").read()[:0]'))
        self.refuses("cargo tree printed nothing")
        cargo.write_text(works)
        self.lines.append("1unknown v1.0.0")
        self.refuses("cargo tree lists unknown 1.0.0 and cargo metadata does not know it")
        os.environ["PATH"] = str(self.root)
        self.refuses("cannot run")


class EmbeddedData(Workspace):
    def rules(self, **rules):
        (self.root / "app" / "third_party.json").write_text(json.dumps(rules))

    def file(self, name, text="x"):
        path = self.root / "app" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    COMPONENT = {
        "id": "table",
        "name": "Example table",
        "type": "data",
        "files": ["src/table.bin"],
        "license_name": "Terms of Example",
        "text": "Copyright Example",
    }

    def test_a_new_embedded_file_is_refused_until_it_is_listed(self):
        self.file("src/table.bin")
        self.rules(scan=["src/*.bin"])
        self.refuses("src/table.bin is embedded and not listed")
        self.rules(scan=["src/*.bin"], components=[self.COMPONENT])
        self.assertIn("Example table: Terms of Example", self.generate())
        self.rules(scan=["src/*.bin"], own={"src/table.bin": "ours"})
        self.assertNotIn("Example table", self.generate())

    def test_a_source_is_credited_only_while_the_data_comes_from_it(self):
        component = {**self.COMPONENT, "holds": {"src/table.bin": "https://example.org/table"}}
        self.file("src/table.bin", '{"source_url": "https://example.org/table"}')
        self.rules(scan=["src/*.bin"], components=[component])
        self.assertIn("Example table: Terms of Example", self.generate())
        self.file("src/table.bin", '{"source_url": "https://example.net/other"}')
        self.refuses("src/table.bin does not contain 'https://example.org/table'")
        # The encoding of our own embedded files.
        packed = gzip.compress(b'{"source_url": "https://example.org/table"}', mtime=0)
        (self.root / "app" / "src" / "table.bin").write_bytes(bytes(byte ^ 0xA7 for byte in packed))
        self.assertIn("Example table: Terms of Example", self.generate())

    def test_a_file_the_sources_include_is_found_without_a_pattern(self):
        self.file("data/words.txt")
        self.file("src/lib.rs", 'const W: &str = include_str!("../data/words.txt");\n')
        self.refuses("data/words.txt is embedded and not listed")

    def test_the_fixtures_of_the_tests_are_not_in_the_product(self):
        self.file("data/words.txt")
        self.file("src/lib.rs", '#[cfg(test)]\nmod tests {\n  const W: &str = include_str!("../data/words.txt");\n}\n')
        self.file("src/tests.rs", 'const W: &str = include_str!("../data/words.txt");\n')
        self.assertIsNotNone(self.generate())

    def test_a_listed_file_that_is_gone_is_refused(self):
        self.rules(components=[self.COMPONENT])
        self.refuses("Example table: no file matches src/table.bin")

    def test_a_licence_file_that_is_gone_is_refused(self):
        self.file("src/table.bin")
        entry = {**self.COMPONENT, "license_files": ["LICENSE.table"]}
        self.rules(components=[entry])
        self.refuses("Example table: its licence file LICENSE.table is")

    def test_a_component_of_a_list_needs_a_licence_with_its_text(self):
        self.known["components"] = [{"id": "c", "name": "C library", "text": "x"}]
        self.refuses("C library: no licence")
        self.known["components"] = [{"id": "c", "name": "C library", "license_name": "Terms"}]
        self.refuses("C library: no licence text")
        (self.root / "lists" / "c.txt").write_text(MIT)
        entry = {"id": "c", "name": "C library", "license": "MIT", "license_files": ["c.txt"]}
        self.known["components"] = [entry]
        self.assertIsNotNone(self.generate(), self.errors)
        self.known["components"] = [{**entry, "license": "MIT AND BSD-3-Clause"}]
        self.refuses("C library: its licence files have no text of BSD-3-Clause")

    def test_a_component_of_a_list_under_the_mpl_needs_the_address_of_its_source(self):
        self.known["source_available_from"]["C library"] = "https://example.org"
        entry = {"id": "c", "name": "C library", "license": "MPL-2.0", "copyright": ["Copyright C Authors"]}
        self.known["components"] = [entry]
        self.refuses("C library: no address for the source of this version")
        self.known["components"] = [{**entry, "archive": "https://example.org/c.tar.gz"}]
        self.assertIsNotNone(self.generate(), self.errors)

    def test_a_native_crate_that_names_a_component_needs_that_component(self):
        self.known["native_crates"]["sys"] = "a component of its own"
        self.generate()
        problems = notices.Known(self.root / "lists").problems()
        self.assertIn("native crate sys names a component, and no component has it in when.crates", problems)

    def test_a_component_that_only_the_packaging_adds_is_asked_for_with_its_version(self):
        self.known["components"] = [
            {
                "id": "setup",
                "name": "Setup engine",
                "when": {"asked": True},
                "needs_version": True,
                "license_name": "Terms",
                "text": "Copyright Setup",
            }
        ]
        self.assertNotIn("Setup engine", self.generate())
        self.refuses("give its version with --with setup=VERSION", "--with", "setup")
        self.assertIn("Setup engine 5.0: Terms", self.generate("--with", "setup=5.0"))
        self.refuses("no maintained list has that id", "--with", "other")

    def test_a_product_without_rust_has_the_components_of_its_list(self):
        script = self.root / "script"
        script.mkdir()
        text = (HERE / "texts" / "Python-2.0.txt").read_text(encoding="utf-8")
        (script / "LICENSE.python.txt").write_text("Copyright (c) Python Authors\n" + text, encoding="utf-8")
        entry = {"license": "Python-2.0", "license_files": ["LICENSE.python.txt"], "version": "3.11.1"}
        entries = [
            {"name": "Python", **entry},
            {"name": "Tcl", **entry, "when": {"platforms": ["linux"]}},
        ]
        (script / "third_party.json").write_text(json.dumps({"components": entries}))
        out = self.root / "out"
        for platform, names in (("linux", ["Python", "Tcl"]), ("windows", ["Python"])):
            command = ["generate", "--product", "Script", "--version", "2.0.0", "--platform", platform]
            command += ["--repository", str(script), "--notices", str(out / "n.txt"), "--sbom", str(out / "s.json")]
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(notices.main(command), 0)
            self.assertIn("PSF hereby grants Licensee", (out / "n.txt").read_text(encoding="utf-8"))
            sbom = json.loads((out / "s.json").read_text())
            self.assertEqual([c["name"] for c in sbom["components"]], names)
            self.assertEqual(len(sbom["dependencies"][0]["dependsOn"]), len(names))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            notices.main(["generate", "--product", "Script", "--version", "2.0.0"])

    def test_a_component_of_one_target_is_only_there(self):
        self.known["components"] = [
            {"id": "c", "name": "C library", "when": {"targets": ["*-musl"]}, "license_name": "Terms", "text": "x"}
        ]
        self.assertNotIn("C library", self.generate())
        self.assertIn("C library", self.generate("--target", "x86_64-unknown-linux-musl"))
        dynamic = self.generate("--target", "x86_64-unknown-linux-musl", "--without", "c")
        self.assertNotIn("C library", dynamic)
        self.refuses("--without c: this product does not have it", "--without", "c")


class Outputs(Workspace):
    def test_flutter_reads_the_registry_file(self):
        self.crate("plain")
        self.crate("ruled", files={"LICENSE": MIT + "-" * 80 + "\nMore.\n"})
        self.assertIsNotNone(self.generate("--registry", str(self.root / "registry.txt")))
        blocks = (self.root / "registry.txt").read_text(encoding="utf-8").split("\n" + "-" * 80 + "\n")
        names = set()
        for block in blocks:
            head, separator, text = block.partition("\n\n")
            self.assertTrue(separator and text.strip(), block[:80])
            names |= set(head.split("\n"))
        self.assertLessEqual({"plain", "ruled", "Rust standard library"}, names)
        # What it is, a paragraph a line, before its texts.
        plain = [block.partition("\n\n")[2] for block in blocks if "plain" in block.partition("\n\n")[0].split("\n")]
        self.assertIn("\n\nLicence: MIT\n\n", plain[0])
        self.assertIn("Permission is hereby granted", plain[-1])

    def test_the_debian_file_has_one_stanza_a_component_and_one_a_licence(self):
        files = {"LICENSE": MIT, "LICENSE-ZLIB": "Altered source versions must be plainly marked as such.\n"}
        self.crate("plain", license="(MIT OR Apache-2.0) AND Zlib", files=files)
        own = self.root / "own.txt"
        own.write_text("Terms of the package.\n\nSecond paragraph.\n")
        path = self.root / "copyright"
        self.assertIsNotNone(
            self.generate("--deb-copyright", str(path), "--deb-license-file", str(own), "--deb-license-name", "Own")
        )
        text = path.read_text(encoding="utf-8")
        stanzas = text.split("\n\n")
        self.assertTrue(
            stanzas[0].startswith("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/")
        )
        self.assertIn("License: Own\n Terms of the package.\n .\n Second paragraph.", stanzas[1])
        plain = next(s for s in stanzas if s.startswith("Files: vendor/plain-1.0.0/*"))
        self.assertIn("\nCopyright: Copyright (c) 2020 Ada Example", plain)
        self.assertIn("\nLicense: MIT or Apache-2.0, and Zlib", plain)
        for one in ("MIT", "Apache-2.0", "Zlib"):
            self.assertEqual(len(re.findall(rf"^License: {re.escape(one)}\n ", text, re.M)), 1, one)


class Expressions(unittest.TestCase):
    def test_the_old_spelling_and_the_precedence(self):
        self.assertEqual(notices.parse_expression("MIT/Apache-2.0"), ("OR", "MIT", "Apache-2.0"))
        tree = notices.parse_expression("MIT OR Apache-2.0 AND ISC")
        self.assertEqual(tree, ("OR", "MIT", ("AND", "Apache-2.0", "ISC")))
        self.assertEqual(notices.expression_text(notices.parse_expression("(A OR B) AND C")), "(A OR B) AND C")
        self.assertEqual(notices.expression_ids(notices.parse_expression("A WITH x OR B")), ["A WITH x", "B"])

    def test_a_broken_expression_is_refused(self):
        for text in ("", "(MIT", "MIT OR", "MIT ISC", "AND MIT"):
            with self.assertRaises(notices.NoticeError, msg=text):
                notices.parse_expression(text)

    def test_the_words_of_a_licence_are_no_copyright_notice(self):
        text = "Copyright [yyyy] [name of copyright owner]\ncopyright notice, this list\nCopyright 2020 Ada\n(c) Bea"
        self.assertEqual(notices.copyright_lines(text), ["Copyright 2020 Ada", "(c) Bea"])


class Flutter(Workspace):
    def setUp(self):
        super().setUp()
        self.app = self.root / "flutter_app"
        self.pub("kit", {"LICENSE": MIT})
        self.rules = {"components": [], "own": {}}

    def pub(self, name, files):
        directory = self.root / "pub" / name
        for path, text in files.items():
            (directory / path).parent.mkdir(parents=True, exist_ok=True)
            (directory / path).write_text(text)
        self.names = getattr(self, "names", []) + [name]

    def generate(self, *options):
        tool = self.app / ".dart_tool"
        tool.mkdir(parents=True, exist_ok=True)
        packages = [{"name": n, "version": "2.0.0", "dependencies": []} for n in self.names]
        packages.append({"name": "test_only", "version": "1.0.0", "dependencies": []})
        packages.append(
            {"name": "flutter_app", "version": "1.0.0", "dependencies": self.names, "devDependencies": ["test_only"]}
        )
        (tool / "package_graph.json").write_text(json.dumps({"roots": ["flutter_app"], "packages": packages}))
        places = [{"name": n, "rootUri": (self.root / "pub" / n).as_uri()} for n in [*self.names, "test_only"]]
        (tool / "package_config.json").write_text(json.dumps({"packages": places}))
        (self.app / "third_party.json").write_text(json.dumps(self.rules))
        return super().generate("--flutter", str(self.app), *options)

    def test_every_package_of_the_app_is_there_and_the_tests_are_not(self):
        text = self.generate("--registry", str(self.root / "registry.txt"))
        self.assertIn("kit 2.0.0: MIT", text)
        self.assertNotIn("test_only", text)
        self.assertEqual(self.entry("kit")["purl"], "pkg:pub/kit@2.0.0")
        # Flutter lists its packages by itself.
        self.assertNotIn("kit", (self.root / "registry.txt").read_text(encoding="utf-8").split())

    def test_a_package_that_flutter_would_not_name_is_in_the_registry_file(self):
        parts = "\n" + "-" * 80 + "\n"
        self.pub("unnamed", {"LICENSE": MIT + parts + "Copyright 2020 Bea\n\n" + MIT})
        self.pub("named", {"LICENSE": "named\nother\n\n" + MIT + parts + "third\n\n" + MIT})
        self.pub("elsewhere", {"LICENSE.md": MIT})
        self.generate("--registry", str(self.root / "registry.txt"))
        words = (self.root / "registry.txt").read_text(encoding="utf-8").split()
        self.assertIn("unnamed", words)
        self.assertIn("elsewhere", words)
        self.assertNotIn("named", words)

    def test_a_licence_file_that_flutter_does_not_read_is_in_the_registry_file(self):
        self.pub("two", {"LICENSE": MIT, "PATENTS": "A grant of patent rights."})
        self.generate("--registry", str(self.root / "registry.txt"))
        text = (self.root / "registry.txt").read_text(encoding="utf-8")
        self.assertIn("two\n\nA grant of patent rights.", text)
        self.assertNotIn(MIT.strip(), text)

    def test_the_licence_of_a_library_inside_a_package_is_read(self):
        self.pub("two", {"LICENSE": MIT, "darwin/INNER_LICENSE.txt": "Inner terms", "example/LICENSE": "Not shipped"})
        text = self.generate("--registry", str(self.root / "registry.txt"))
        self.assertIn("two 2.0.0: MIT", text)
        self.assertIn("Inner terms", text)
        self.assertNotIn("Not shipped", text)
        self.assertIn("two\n\nInner terms", (self.root / "registry.txt").read_text(encoding="utf-8"))

    def test_the_version_of_a_library_is_read_where_the_build_reads_it(self):
        self.pub("plugin", {"LICENSE": MIT, "native/version.txt": "version=1.4\n"})
        entry = {"name": "Native", "license_name": "Terms", "text": "x"}
        entry["version_in"] = {"pub": "plugin", "file": "native/*.txt", "pattern": "version=(\\S+)"}
        self.rules["components"] = [entry]
        self.assertIn("Native 1.4: Terms", self.generate())
        entry["version_in"] = {"file": "build.gradle", "pattern": "lib:(\\S+)"}
        (self.app / "build.gradle").write_text("lib:3.1\n")
        entry["archives"] = {"3.0": "https://example.org/3.0"}
        self.refuses("Native: `archives` has no address for the source of version 3.1")
        entry["archives"]["3.1"] = "https://example.org/3.1"
        self.assertIn("Native 3.1: Terms", self.generate())
        entry["version_in"]["file"] = "gone.gradle"
        self.refuses("Native: no version in gone.gradle of the repository")

    def test_a_file_that_the_build_writes_is_not_expected_in_the_list(self):
        self.pub("one", {"LICENSE": MIT})
        self.rules["scan"] = ["assets/*"]
        (self.app / "assets").mkdir(parents=True)
        (self.app / "assets" / "made.txt").write_text("x")
        self.refuses("assets/made.txt is embedded and not listed")
        self.rules["generated"] = ["assets/made.txt"]
        self.generate()

    def test_a_package_without_a_licence_file_is_refused(self):
        self.pub("bare", {"README.md": "x"})
        self.refuses("pub package bare 2.0.0 has no licence file")

    def test_a_package_with_an_unknown_licence_is_refused_until_it_is_named(self):
        self.pub("paid", {"LICENSE": "Buy a licence first.\n"})
        self.refuses("pub package paid 2.0.0: a licence this script does not recognise")
        self.rules["pub_licenses"] = {"paid": {"license_name": "Paid Terms"}}
        self.assertIn("paid 2.0.0: Paid Terms", self.generate())
        self.rules["pub_licenses"]["gone"] = {"license_name": "Paid Terms"}
        self.refuses("pub package gone is in `pub_licenses` of third_party.json and not in the app")

    def test_a_platform_library_that_a_plugin_asks_for_is_refused_until_it_is_provided(self):
        self.pub(
            "plugin",
            {
                "LICENSE": MIT,
                "android/build.gradle": "dependencies {\n  implementation 'org.example:lib:1.0'\n}\n",
                "ios/plugin.podspec": "s.dependency 'Flutter'\ns.dependency 'ExamplePod/Core', '1.0'\n",
                "ios/plugin/Package.swift": '.package(url: "https://github.com/example/Example-Swift.git", from: "1.0")',
                "windows/CMakeLists.txt": "FetchContent_Declare(\n  example-native\n",
            },
        )
        self.refuses("plugin needs the maven library org.example:lib")
        for one in ("pods library ExamplePod", "swift library example-swift", "cmake library example-native"):
            self.assertIn(one, self.errors)
        self.rules["components"] = [
            {
                "id": "example",
                "name": "Example libraries",
                "license_name": "Terms",
                "text": "Copyright Example",
                "provides": {
                    "maven": ["org.example:*"],
                    "pods": ["ExamplePod"],
                    "swift": ["example-swift"],
                    "cmake": ["example-native"],
                },
            }
        ]
        self.assertIn("Example libraries: Terms", self.generate())

    def test_what_the_build_resolved_is_in_the_sbom_or_refused(self):
        self.rules["components"] = [
            {
                "id": "example",
                "name": "Example libraries",
                "license_name": "Terms",
                "text": "Copyright Example",
                "provides": {"maven": ["org.example:*"], "pods": ["ExamplePod"], "swift": ["example-swift"]},
            }
        ]
        maven = field(1, b"org.example") + field(2, b"lib") + field(5, b"3.1")
        (self.root / "dependencies.pb").write_bytes(field(1, field(1, maven)) + field(2, b""))
        (self.root / "Podfile.lock").write_text(
            "PODS:\n  - ExamplePod/Core (1.2):\n    - Flutter\n  - Flutter (1.0.0)\n  - kit (0.0.1):\n    - Flutter\n\n"
            "DEPENDENCIES:\n  - Other (9)\n"
        )
        (self.root / "Package.resolved").write_text(
            json.dumps({"pins": [{"identity": "example-swift", "state": {"version": "4.0", "revision": "abc"}}]})
        )
        options = [
            o
            for n in ("dependencies.pb", "Podfile.lock", "Package.resolved")
            for o in ("--resolved", str(self.root / n))
        ]
        self.assertIsNotNone(self.generate(*options), self.errors)
        found = {c.get("purl") for c in self.sbom["components"]}
        self.assertLessEqual(
            {"pkg:maven/org.example/lib@3.1", "pkg:cocoapods/ExamplePod@1.2", "pkg:swift/example-swift@4.0"}, found
        )
        self.rules["components"][0]["provides"] = {}
        self.refuses("the build has the maven library org.example:lib 3.1", *options)
        (self.root / "dependencies.pb").write_bytes(b"")
        self.refuses("names no library", *options)

    def test_a_gradle_lock_says_what_the_release_app_has_and_what_left_it(self):
        entry = {
            "id": "example",
            "name": "Example libraries",
            "license_name": "Terms",
            "text": "Copyright Example",
            "provides": {"maven": ["org.example:*"]},
        }
        self.rules["components"] = [entry]
        lock = self.root / "gradle.lockfile"
        lock.write_text(
            "# This is a Gradle generated file for dependency locking.\n"
            "org.example:lib:3.1=debugRuntimeClasspath,releaseRuntimeClasspath\n"
            "org.example:desugar:2.0=coreLibraryDesugaring\n"
            "org.debug:only:1.0=debugRuntimeClasspath\nempty=\n"
        )
        options = ("--resolved", str(lock))
        self.assertIsNotNone(self.generate(*options), self.errors)
        found = {c["purl"] for c in self.sbom["components"] if c.get("purl", "").startswith("pkg:maven/")}
        self.assertEqual({"pkg:maven/org.example/lib@3.1", "pkg:maven/org.example/desugar@2.0"}, found)
        self.rules["components"] = [
            entry,
            {**entry, "id": "gone", "name": "Gone libraries", "provides": {"maven": ["org.gone:lib"]}},
        ]
        self.refuses("Gone libraries provides maven libraries of which", *options)
        self.rules["components"] = []
        self.refuses("the build has the maven library org.example:lib 3.1", *options)


class LicenceWords(unittest.TestCase):
    def test_every_standard_text_is_recognised_as_its_licence(self):
        ids = {p.stem.replace("-WITH-", " WITH ") for p in (HERE / "texts").glob("*.txt")}
        self.assertEqual(set(notices.LICENCE_WORDS), ids)
        known = notices.Known()
        for one in sorted(ids):
            self.assertTrue(notices.holds(known.standard_text(one), one), one)

    def test_licences_that_share_their_first_words_are_told_apart(self):
        known = notices.Known()
        for ids in (
            ("HPND-sell-variant", "MIT-open-group"),
            ("MIT", "MIT-Modern-Variant"),
            ("X11", "X11-distribute-modifications-variant"),
        ):
            for one in ids:
                self.assertEqual([i for i in ids if notices.holds(known.standard_text(one), i)], [one])
        # The licence of Python 2.0 has the agreement of Python 1.6b1 in it, not that of 1.6.1.
        self.assertFalse(notices.holds(known.standard_text("Python-2.0"), "Python-2.0.1"))

    def test_a_mention_of_a_licence_is_not_its_text(self):
        for text in ("Licensed under the Apache License, Version 2.0", "MIT License", "See the Mozilla Public License"):
            self.assertFalse([one for one in notices.LICENCE_WORDS if notices.holds(text, one)], text)

    def test_the_best_choice_of_an_expression_counts(self):
        texts = [("LICENSE", MIT)]
        for expression, missing in (
            ("MIT OR Apache-2.0", []),
            ("MIT AND BSD-3-Clause", ["BSD-3-Clause"]),
            ("(MIT OR Apache-2.0) AND ISC", ["ISC"]),
            ("(MIT AND ISC) OR Zlib", ["ISC"]),
        ):
            self.assertEqual(notices.licences_without_text(notices.parse_expression(expression), texts), missing)


class ThisRepository(unittest.TestCase):
    def test_the_maintained_lists_are_complete(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            status = notices.main(["check", str(HERE.parent.parent)])
        self.assertEqual(status, 0, out.getvalue())


if __name__ == "__main__":
    unittest.main()
