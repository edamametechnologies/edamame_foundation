#!/usr/bin/env python3
"""Third-party notices and SBOM of an EDAMAME product.

One generator for every product. It reads the dependency graph of the binary a
release job builds (`cargo tree` and `cargo metadata`, with that job's target
and features), the pub packages of the Flutter app when there is one, and the
maintained lists of what no package manager knows, and writes:

  --notices FILE    the notices for people: every component, its licence, its
                    copyright notices, the licence texts, the places where the
                    source of the MPL components is;
  --sbom FILE       the same components as CycloneDX JSON, for scanners;
  --deb-copyright   the Debian copyright file (machine-readable format 1.0);
  --registry FILE   the notices in the format of Flutter's licence registry,
                    without the pub packages (Flutter lists those itself).

It fails on a component without the text of its licence, on a licence it does
not know, on a native library or an embedded data file that no maintained list
names, and on a listed component or file that is gone. The same commit gives the same
bytes: nothing in the output depends on the time or on the host.

The maintained lists (JSON):

  components.json (beside this file)   what belongs to no crate of ours: the
      Rust standard library, musl, libpcap, WiX, our forks and their upstream,
      the native code that crates bundle, crates published without a licence
      file or with one of a part that is `not_in_the_product`, the projects
      that publish the source of the MPL components;
  third_party.json (root of a crate or of the app)   the third-party data,
      fonts, icons and platform libraries that this repository embeds.

Only the Python standard library, 3.8 or later: it runs on the release runners
and in the build containers as they are.
"""

import argparse
import datetime
import fnmatch
import functools
import gzip
import hashlib
import html
import json
import os
import re
import subprocess
import sys
import textwrap
import uuid
from pathlib import Path
from urllib.parse import quote, unquote, urlparse

HERE = Path(__file__).resolve().parent
GENERATOR_VERSION = "1"
FLUTTER_SEPARATOR = "-" * 80
WIDTH = 100

LICENSE_FILE = re.compile(
    r"^(.*[-_.])?(licen[cs]es?|copying|copyright|notices?|unlicen[cs]e|patents|third[-_]party([-_]\w+)?"
    r"|acknowledge?ments?)([-_. ].*)?$",
    re.I,
)
LICENSE_SUFFIXES = {"", ".txt", ".md", ".rst", ".markdown", ".html"}
# LICENSE.httprouter and LICENSE-APACHE-2.0 are licences, licenses.rs is not.
SOURCE_SUFFIXES = set(
    ".bat .c .cc .cmake .cpp .css .dart .go .gradle .gz .h .hpp .in .java .js .json .kt .lock .m .mm .png .ps1 .py .rb "
    ".rs .sh .spdx .svg .swift .template .tmpl .toml .ts .xcprivacy .xml .yaml .yml .zip".split()
)
SKIPPED_DIRS = {
    "target",
    ".git",
    "node_modules",
    ".github",
    "example",
    "examples",
    "tests",
    "test",
    "build",
    ".dart_tool",
    "pigeons",  # Flutter's plugins: input of a code generator
}


class NoticeError(Exception):
    """The output would be incomplete or wrong. Every message names the fix."""


# ---------------------------------------------------------------------------
# Licence expressions
# ---------------------------------------------------------------------------


def parse_expression(text):
    """The SPDX expression of `text` as a tree: an id (str) or (op, left, right)."""
    # "MIT/Apache-2.0" is the old crates.io spelling of OR.
    tokens = re.findall(r"\(|\)|[A-Za-z0-9.+:-]+", text.replace("/", " OR "))
    position = 0

    def peek():
        return tokens[position] if position < len(tokens) else None

    def take():
        nonlocal position
        token = peek()
        if token is None:
            raise NoticeError(f"licence expression {text!r} ends too early")
        position += 1
        return token

    def atom():
        token = take()
        if token == "(":
            inner = disjunction()
            if take() != ")":
                raise NoticeError(f"licence expression {text!r}: a parenthesis is not closed")
            return inner
        if token in (")", "AND", "OR", "WITH"):
            raise NoticeError(f"licence expression {text!r}: unexpected {token}")
        if peek() == "WITH":
            take()
            return f"{token} WITH {take()}"
        return token

    def conjunction():
        left = atom()
        while peek() == "AND":
            take()
            left = ("AND", left, atom())
        return left

    def disjunction():
        left = conjunction()
        while peek() == "OR":
            take()
            left = ("OR", left, conjunction())
        return left

    if not tokens:
        raise NoticeError("empty licence expression")
    tree = disjunction()
    if position != len(tokens):
        raise NoticeError(f"licence expression {text!r}: unexpected {peek()}")
    return tree


def expression_ids(tree):
    if isinstance(tree, str):
        return [tree]
    ids = []
    for branch in tree[1:]:
        for one in expression_ids(branch):
            if one not in ids:
                ids.append(one)
    return ids


def expression_text(tree, parent=None):
    if isinstance(tree, str):
        return tree
    op, left, right = tree
    text = f"{expression_text(left, op)} {op} {expression_text(right, op)}"
    return f"({text})" if parent == "AND" and op == "OR" else text


def requires(tree, licence):
    """Whether `licence` applies whatever alternative of the expression is taken."""
    if isinstance(tree, str):
        return tree == licence
    op, left, right = tree
    if op == "OR":
        return requires(left, licence) and requires(right, licence)
    return requires(left, licence) or requires(right, licence)


# ---------------------------------------------------------------------------
# Texts
# ---------------------------------------------------------------------------


def clean_text(raw):
    """A licence file as LF text without a byte order mark or trailing blanks."""
    if isinstance(raw, bytes):
        try:
            raw = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            raw = raw.decode("latin-1")
    raw = raw.replace("\r\n", "\n").replace("\r", "\n").replace("\f", "\n")
    lines = [re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", line).rstrip() for line in raw.split("\n")]
    return "\n".join(lines).strip("\n")


def text_key(text):
    """Two texts that differ only by their white space are the same notice."""
    return hashlib.sha256(" ".join(text.split()).encode()).hexdigest()


COPYRIGHT_LINE = re.compile(r"^[\W_]*(?:portions\s+)?(?:copyright\b|\(c\)\s|©)", re.I)
NOT_A_HOLDER = re.compile(
    r"copyright (notice|holder|owner|licen[cs]e|law|statement|interest|treaty|and related|and permission|ownership"
    r"|protection|or other|laws|disclaimer|\[|<|\{|yyyy)|\[yyyy\]|<year>|\[year\]|<copyright|name of copyright owner|copyright \(c\) <",
    re.I,
)


def copyright_lines(text):
    """The copyright statements of a licence text, without the licence's own words."""
    found = []
    for line in text.split("\n"):
        line = line.strip().strip("*#/ ").strip()
        if not COPYRIGHT_LINE.match(line) or NOT_A_HOLDER.search(line) or len(line) > 300:
            continue
        if not re.search(r"\d{4}|\bthe\b|\bby\b|\(c\)|©", line, re.I):
            continue
        line = re.sub(r"\s+", " ", line)
        if line not in found:
            found.append(line)
    return found


def is_license_file(path):
    return path.suffix.lower() not in SOURCE_SUFFIXES and bool(LICENSE_FILE.match(path.name))


def license_files(root, stop_at=None):
    """The licence, copyright and notice files of a source tree, sorted.

    Bundled sources (a C library inside a crate) keep theirs beside them, so
    the whole tree is read, except its tests, examples and build outputs. The
    files of a REUSE `LICENSES` directory count whatever their name.
    """
    root = Path(root)
    found = []
    for directory, names, files in os.walk(root):
        names[:] = sorted(n for n in names if n.lower() not in SKIPPED_DIRS)
        here = Path(directory)
        reuse = here.name.lower() in ("licenses", "licences") and here != root
        for name in sorted(files):
            path = here / name
            if path.is_file() and ((reuse and path.suffix.lower() in LICENSE_SUFFIXES) or is_license_file(path)):
                if path.stat().st_size:
                    found.append(path)
    # A crate of a repository with several: the repository's own files.
    parent = root
    while not found and stop_at and parent != Path(stop_at):
        parent = parent.parent
        found = [p for p in sorted(parent.iterdir()) if p.is_file() and is_license_file(p) and p.stat().st_size]
    return found


# Code that a component took from somebody else often keeps its licence where it
# is: in a comment of the source file, and in no licence file.
COMMENTED_SOURCES = set(".c .cc .cpp .dart .h .hpp .inc .java .js .kt .m .mm .proto .rs .s .swift".split())
SOURCE_COMMENT = re.compile(r"/\*.*?\*/|(?:^[ \t]*//[^\n]*(?:\n|\Z))+", re.S | re.M)
SOURCE_GRANT = re.compile(
    r"permission is (?:hereby )?granted|permission to use, copy|redistribution and use in source|is freely granted",
    re.I,
)
# Quick, for the many files without one: a comment may break the sentence anywhere.
GRANT_WORDS = (b"ermission is", b"ermission to", b"edistribution and", b"reely granted")
HOLDER_LINE = re.compile(r"copyright\s*(?:\(c\)|©|\d{4}|by\b|the\b)|(?:\(c\)|©)\s*\d{4}", re.I)


def plain_words(text):
    return " ".join(re.findall(r"\w+", text.lower()))


@functools.lru_cache(maxsize=None)
def source_comments(root):
    """[(file, text)]: the comments of a source tree that give a licence."""
    found = []
    for directory, names, files in os.walk(root):
        names[:] = sorted(n for n in names if n.lower() not in SKIPPED_DIRS and n not in ("benches", "fuzz"))
        for name in sorted(files):
            path = Path(directory, name)
            if path.suffix.lower() not in COMMENTED_SOURCES or name == "build.rs" or not path.is_file():
                continue
            raw = path.read_bytes()
            if not any(words in raw for words in GRANT_WORDS):
                continue
            for comment in SOURCE_COMMENT.findall(clean_text(raw) + "\n"):
                lines = [re.sub(r"^\s*(?:/\*[*!]?|\*+/|\*(?!\w)|//[/!]*)[ ]?", "", one) for one in comment.split("\n")]
                text = clean_text("\n".join(one.replace("*/", "") for one in lines))
                if SOURCE_GRANT.search(" ".join(text.split())) and HOLDER_LINE.search(text):
                    found.append((path.relative_to(root).as_posix(), text))
    return found


def source_notices(root, texts):
    """[(label, text)]: the licences in the comments of a source tree that `texts` does not have.

    Files that differ only by their first lines, the copyright notices, share one text.
    """
    have = plain_words("\n".join(text for _, text in texts))
    held = {one for one in LICENCE_WORDS for _, text in texts if holds(text, one)}
    groups = {}
    for place, text in source_comments(root):
        known_holders = all(plain_words(one) in have for one in text.split("\n") if HOLDER_LINE.search(one))
        if known_holders and any(holds(text, one) for one in held):
            continue
        lines = text.split("\n")
        first = next((n for n, one in enumerate(lines) if one.strip() and not HOLDER_LINE.search(one)), len(lines))
        holders, places = groups.setdefault("\n".join(lines[first:]), ([], []))
        holders += [one.strip() for one in lines[:first] if one.strip() and one.strip() not in holders]
        places.append(place)
    return [
        (
            "in " + places[0] + (f" and {len(places) - 1} more" if len(places) > 1 else ""),
            "\n".join(sorted(holders) + ([""] if holders else []) + [body]).strip("\n"),
        )
        for body, (holders, places) in groups.items()
    ]


# ---------------------------------------------------------------------------
# Maintained lists
# ---------------------------------------------------------------------------


def load_json(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError) as error:
        raise NoticeError(f"cannot read {path}: {error}")


class Known:
    """components.json and the standard licence texts."""

    def __init__(self, directory=HERE):
        self.directory = Path(directory)
        data = load_json(self.directory / "components.json")
        self.first_party = set(data["first_party"])
        self.forks = data["forks"]
        self.native = data["native_crates"]
        self.crates = data["crates"]
        self.source_licenses = data["source_licenses"]
        self.sources = data["source_available_from"]
        self.components = data["components"]
        self.notices = data["notices"]

    def crate(self, name):
        """What `crates` says of a crate; a name may be a pattern (objc2-*)."""
        if name in self.crates:
            return self.crates[name]
        return next((entry for pattern, entry in sorted(self.crates.items()) if fnmatch.fnmatchcase(name, pattern)), {})

    def standard_text(self, licence):
        path = self.directory / "texts" / (licence.replace(" WITH ", "-WITH-") + ".txt")
        if not path.is_file() or licence not in LICENCE_WORDS:
            raise NoticeError(
                f"unknown licence {licence!r}: read it, and when we may ship under it add its text as "
                f"tools/notices/texts/{path.name} and words of that text to LICENCE_WORDS"
            )
        return clean_text(path.read_bytes())

    def expression(self, text, who):
        try:
            tree = parse_expression(text)
            for one in expression_ids(tree):
                self.standard_text(one)
        except NoticeError as error:
            raise NoticeError(f"{who}: {error}")
        return tree

    def problems(self):
        """What is wrong in components.json by itself."""
        found = []
        ids = [entry.get("id") for entry in self.components]
        found += [f"the id {one} is there twice" for one in sorted({i for i in ids if ids.count(i) > 1})]
        for entry in self.components:
            try:
                listed_component({**entry, "needs_version": False}, self.directory, self, {})
            except NoticeError as error:
                found.append(str(error))
        for name, entry in sorted(self.crates.items()):
            if entry.get("license"):
                try:
                    self.expression(entry["license"], name)
                except NoticeError as error:
                    found.append(str(error))
        listed = {crate for entry in self.components for crate in entry.get("when", {}).get("crates", [])}
        for name, text in sorted(self.native.items()):
            if "component" in text and name not in listed:
                found.append(f"native crate {name} names a component, and no component has it in when.crates")
        return found


# ---------------------------------------------------------------------------
# Components
# ---------------------------------------------------------------------------


class Component:
    """One component of a product, with its licence and its texts."""

    def __init__(self, name, version="", group="Rust crates", kind="library"):
        self.name = name
        self.version = version or ""
        self.group = group
        self.kind = kind  # the CycloneDX type
        self.tree = None  # the licence expression
        self.license_name = ""  # a licence that has no SPDX id; for a crate of ours, what its manifest says
        self.texts = []  # (file name or label, text)
        self.holders = []  # copyright notices that no text of ours carries
        self.source = ""  # where the project is
        self.archive = ""  # where the source of this version is
        self.purl = ""
        self.sha256 = ""
        self.cpe = ""  # what vulnerability databases call it
        self.note = ""
        self.build_only = False  # runs in the build and is not in the product
        self.first_party = False

    @property
    def key(self):
        return (self.group, self.name.lower(), self.version, self.purl)

    @property
    def title(self):
        return f"{self.name} {self.version}".strip()

    @property
    def licence(self):
        return expression_text(self.tree) if self.tree else self.license_name

    @property
    def ref(self):
        return self.purl or f"component:{quote(self.name)}@{quote(self.version)}"

    @property
    def copyright(self):
        found = list(self.holders)
        for _, text in self.texts:
            found += [line for line in copyright_lines(text) if line not in found]
        return found


def run(command, cwd=None):
    """The output of a command; its error output only when it fails."""
    try:
        result = subprocess.run([str(c) for c in command], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    except OSError as error:
        raise NoticeError(f"cannot run {command[0]}: {error}")
    if result.returncode:
        tail = result.stderr.decode("utf-8", "replace").strip().split("\n")[-12:]
        raise NoticeError(f"{' '.join(map(str, command))} failed:\n  " + "\n  ".join(tail))
    return result.stdout.decode("utf-8", "replace")


# Words that are in the text of a licence and not in a mention of it.
LICENCE_WORDS = {
    "0BSD": ("with or without fee is hereby granted.",),
    "Apache-2.0": ("terms and conditions for use, reproduction, and distribution",),
    "Apache-2.0 WITH LLVM-exception": (
        "terms and conditions for use, reproduction, and distribution",
        "as an exception, if, as a result of your compiling your source code",
    ),
    "BSD-2-Clause": ("redistribution and use in source and binary forms",),
    "BSD-3-Clause": ("redistribution and use in source and binary forms", "endorse or promote products"),
    "BSL-1.0": ("boost software license", "permission is hereby granted, free of charge"),
    "CC-BY-4.0": ("creative commons attribution 4.0", "the licensor hereby grants you"),
    "CC0-1.0": ("affirmer", "waive"),
    "CDLA-Permissive-2.0": ("community data license agreement", "a data recipient may"),
    "CNRI-Python": ("cnri open source license agreement", "cnri hereby grants licensee"),
    "FTL": ("the freetype project license", "this license grants a worldwide"),
    "GPL-2.0-only WITH Classpath-exception-2.0": (
        "you may copy and distribute verbatim copies of the program",
        "permission to link this library with independent modules",
    ),
    "HPND-sell-variant": (
        "permission to use, copy, modify, distribute, and sell this software and its documentation",
        "advertising or publicity pertaining to distribution of the software",
    ),
    "ISC": ("permission to use, copy, modify, and", "with or without fee is hereby granted, provided that"),
    "MIT": ("permission is hereby granted, free of charge", "to deal in the software without restriction"),
    "MIT-0": ("permission is hereby granted, free of charge", "to deal in the software without restriction"),
    "MIT-Modern-Variant": (
        "permission is hereby granted, without written agreement and without license or royalty fees",
        "the above copyright notice and the following two paragraphs",
    ),
    "MIT-open-group": (
        "permission to use, copy, modify, distribute, and sell this software and its documentation",
        "the name of the open group shall not be used in advertising",
    ),
    "MPL-2.0": ("mozilla public license", "each contributor hereby grants you"),
    "MS-RL": ("microsoft reciprocal license", "each contributor grants you"),
    "OFL-1.1": ("sil open font license", "permission & conditions"),
    "Python-2.0": ("python software foundation license version 2", "psf hereby grants licensee"),
    "Python-2.0.1": (
        "python software foundation license version 2",
        "psf hereby grants licensee",
        "cnri license agreement for python 1.6.1",
    ),
    "TCL": ("the authors hereby grant permission to use, copy, modify, distribute, and license this software",),
    "Unicode-3.0": ("unicode license v3", "permission is hereby granted, free of charge"),
    "Unicode-DFS-2016": ("unicode, inc. license agreement", "permission is hereby granted, free of charge"),
    "Unlicense": ("this is free and unencumbered software",),
    "X11": ("to deal in the software without restriction", "name of the x consortium"),
    "X11-distribute-modifications-variant": (
        "distribute, distribute with modifications, sublicense",
        "name(s) of the above copyright holders shall not be used in advertising",
    ),
    "Zlib": ("altered source versions must be plainly marked",),
    "bzip2-1.0.6": (
        "altered source versions must be plainly marked",
        "redistribution and use in source and binary forms",
    ),
}


def holds(text, licence):
    """Whether `text` is, or contains, the text of `licence`."""
    lines = [re.sub(r"^\s*(//+|[#*>]+)(\s|$)", "", line) for line in text.lower().split("\n")]
    words = " ".join(" ".join(lines).split())
    return all(mark in words for mark in LICENCE_WORDS[licence])


def alternatives(tree):
    """What an expression lets us choose from: the licences of each choice."""
    if isinstance(tree, str):
        return [[tree]]
    op, left, right = tree
    if op == "OR":
        return alternatives(left) + alternatives(right)
    return [a + [one for one in b if one not in a] for a in alternatives(left) for b in alternatives(right)]


def licences_without_text(tree, texts):
    """The licences of the best choice whose text is not in `texts`."""
    missing = [[one for one in choice if not any(holds(t, one) for _, t in texts)] for choice in alternatives(tree)]
    return min(missing, key=len)


# ---------------------------------------------------------------------------
# Rust crates
# ---------------------------------------------------------------------------

TREE_LINE = re.compile(r"^(\d+)(\S+) v(\S+)(.*)$")


def parse_tree(text):
    """`cargo tree --prefix depth --format {p}` as (roots, edges).

    A node is (name, version, path or address). cargo prints the children of a
    crate once and marks its other places with (*).
    """
    roots, edges, stack = [], {}, []
    for line in text.splitlines():
        if not line.strip():
            continue
        match = TREE_LINE.match(line)
        if not match:
            raise NoticeError(f"cargo tree: a line this script does not read: {line!r}")
        depth = int(match[1])
        details = [d for d in re.findall(r"\(([^()]*)\)", match[4]) if d not in ("proc-macro", "*")]
        node = (match[2], match[3], details[0] if details else "")
        del stack[depth:]
        if len(stack) != depth:
            raise NoticeError(f"cargo tree: a line without its parent: {line!r}")
        edges.setdefault(node, set())
        if stack:
            edges[stack[-1]].add(node)
        else:
            roots.append(node)
        stack.append(node)
    if not roots:
        raise NoticeError("cargo tree printed nothing")
    return roots, edges


def reachable(roots, edges, without=frozenset()):
    done, queue = set(), [r for r in roots if r not in without]
    while queue:
        node = queue.pop()
        if node not in done:
            done.add(node)
            queue.extend(n for n in edges.get(node, ()) if n not in without)
    return done


def lock_checksums(lockfile):
    """{(name, version): sha256} of the registry crates of a Cargo.lock."""
    sums = {}
    if Path(lockfile).is_file():
        for block in Path(lockfile).read_text(encoding="utf-8").split("[[package]]")[1:]:
            fields = dict(re.findall(r'^(name|version|checksum) = "([^"]*)"$', block, re.M))
            if "checksum" in fields:
                sums[(fields["name"], fields["version"])] = fields["checksum"]
    return sums


class Graph:
    """One dependency graph: a manifest with its features, for one target."""

    def __init__(self, manifest, target, features="", default_features=True, locked=True):
        manifest = Path(manifest)
        if manifest.is_dir():
            manifest = manifest / "Cargo.toml"
        if not manifest.is_file():
            raise NoticeError(f"no manifest at {manifest}")
        options = ["--manifest-path", manifest]
        if locked:
            options.append("--locked")
        if features:
            options += ["--features", features]
        if not default_features:
            options.append("--no-default-features")
        # In the crate's directory: its rust-toolchain.toml and .cargo/config.toml count.
        here = manifest.parent
        # What a procedural macro needs is built for the host.
        host = re.search(r"^host: (\S+)$", run(["rustc", "-vV"], here), re.M)[1]
        filters = [option for one in sorted({target, host}) for option in ("--filter-platform", one)]
        meta = json.loads(run(["cargo", "metadata", "--format-version", "1", *filters, *options], here))
        self.packages = {}
        for package in meta["packages"]:
            self.packages.setdefault((package["name"], package["version"]), []).append(package)
        self.checksums = lock_checksums(Path(meta["workspace_root"]) / "Cargo.lock")
        # `cargo metadata` lists more than a build uses (it merges the features
        # of every target and kind): what is built comes from `cargo tree`.
        self.roots, self.edges = parse_tree(
            run(
                ["cargo", "tree", "--target", target, "-e", "normal", "--prefix", "depth", "--format", "{p}", *options],
                here,
            )
        )
        self.nodes = {node: self.package(node) for node in self.edges}
        macros = {n for n, p in self.nodes.items() if any("proc-macro" in t["kind"] for t in p["targets"])}
        self.linked = reachable(self.roots, self.edges, macros)
        self.add_native_sources()

    def package(self, node):
        name, version, origin = node
        found = self.packages.get((name, version), [])
        if len(found) > 1 and origin:
            revision = origin.rsplit("#", 1)[-1]
            found = [p for p in found if revision in (p["source"] or p["manifest_path"])] or found
        elif len(found) > 1:
            found = [p for p in found if (p["source"] or "").startswith("registry+")] or found
        if not found:
            raise NoticeError(f"cargo tree lists {name} {version} and cargo metadata does not know it")
        return found[0]

    def add_native_sources(self):
        """A `*-src` crate that a build script compiles (openssl-src) is linked too."""
        for node in list(self.linked):
            for dependency in self.nodes[node]["dependencies"]:
                if dependency["kind"] != "build" or not dependency["name"].endswith("-src"):
                    continue
                for (name, version), found in self.packages.items():
                    if name == dependency["name"]:
                        extra = (name, version, "")
                        self.nodes[extra] = found[0]
                        self.linked.add(extra)
                        self.edges.setdefault(extra, set())
                        self.edges[node].add(extra)


def crate_source(package):
    """(where the project is, where the source of this version is, purl)."""
    name, version, source = package["name"], package["version"], package["source"] or ""
    project = package.get("repository") or package.get("homepage") or ""
    purl = f"pkg:cargo/{quote(name)}@{quote(version, safe='.-')}"
    if source.startswith("registry+"):
        archive = f"https://static.crates.io/crates/{name}/{name}-{version}.crate"
        return project or f"https://crates.io/crates/{name}", archive, purl
    if source.startswith("git+"):
        address, _, revision = source[4:].partition("#")
        address = re.sub(r"\.git$", "", address.split("?")[0])
        purl += "?vcs_url=" + quote(f"git+{address}@{revision}", safe="")
        return address, f"{address}/tree/{revision}", purl
    # A crate beside the one that is built is in no registry: a package URL would name one of crates.io.
    return project, "", ""


def checkout_root(package):
    """The directory of the repository that a crate from git is in."""
    if not (package["source"] or "").startswith("git+"):
        return None
    directory = Path(package["manifest_path"]).parent
    for parent in [directory, *directory.parents]:
        if parent.parent.parent.name == "checkouts" or (parent / ".git").exists():
            return parent
    return directory


OUR_REPOSITORIES = "github.com/edamametechnologies/"


def crate_component(package, checksum, known):
    name, version, source = package["name"], package["version"], package["source"] or ""
    who = f"crate {name} {version}"
    component = Component(name, version)
    component.source, component.archive, component.purl = crate_source(package)
    component.sha256 = checksum or ""
    from_us = not source or OUR_REPOSITORIES in source
    if from_us and name in known.first_party:
        component.first_party = True
        component.license_name = package.get("license") or ""
        return component
    fork = known.forks.get(name)
    if from_us and not fork:
        raise NoticeError(f"{who} is in a repository of ours: name it in `first_party` or `forks` of components.json")
    listed = known.crate(name)
    expression = listed.get("license") or package.get("license")
    if not expression:
        raise NoticeError(f"{who} declares no licence: name it in `crates` of components.json")
    component.tree = known.expression(expression, who)
    component.note = listed.get("note", "")
    if fork and from_us:
        component.note = f"copy of {fork['upstream']} ({fork['by']}) with our changes, published at the address above"
    directory = Path(package["manifest_path"]).parent
    files = license_files(directory, checkout_root(package))
    if package.get("license_file") and (directory / package["license_file"]).is_file():
        declared = (directory / package["license_file"]).resolve()
        if declared not in [f.resolve() for f in files]:
            files.insert(0, declared)
    labels = [(path.relative_to(directory).as_posix() if directory in path.parents else path.name) for path in files]
    left_out = listed.get("not_in_the_product", {})
    for name in sorted(set(left_out) - set(labels)):
        raise NoticeError(f"{who} has no {name}: remove it from `not_in_the_product` of the crate in components.json")
    for path, label in zip(files, labels):
        if label not in left_out:
            component.texts.append((label, clean_text(path.read_bytes())))
    # A NOTICE is no licence text, and neither is the licence of a bundled library.
    missing = licences_without_text(component.tree, component.texts)
    if missing:
        ids = expression_ids(component.tree)
        if any(holds(text, one) for one in ids for _, text in component.texts):
            # Two licences that apply together, and the text of one: whose is the other part?
            if not listed.get("copyright"):
                raise NoticeError(
                    f"{who} is under {component.licence} and no file of it has the text of {' and '.join(missing)}: "
                    "read its copyright notice in its repository and add it to `crates` of components.json"
                )
            ids = missing
        add_standard_texts(component, known, listed.get("copyright"), package.get("authors"), who, ids)
    component.texts += source_notices(directory, component.texts)
    return component


def add_standard_texts(component, known, holders, authors, who, ids=None):
    """For what is published without a licence file: the texts of its licences."""
    if holders:
        component.holders = list(holders)
    elif authors:
        component.holders = ["Authors: " + ", ".join(authors)]
    elif not component.copyright:
        raise NoticeError(
            f"{who} has no licence file and names no author: read its copyright notice in its repository and add it "
            "to `crates` of components.json"
        )
    for one in ids or expression_ids(component.tree):
        component.texts.append((f"standard text of {one}", known.standard_text(one)))


def check_native(packages, known):
    """The crates that bundle or link a native library and are not declared."""
    return [
        f"crate {p['name']} {p['version']} links the native library {p['links']!r}: say in `native_crates` of "
        "components.json what it bundles"
        for p in packages
        if p.get("links") and p["name"] not in known.native and p["name"] not in known.first_party
    ]


def rust_std_component(directory):
    """The standard library, from the notices that its own toolchain carries."""
    sysroot = Path(run(["rustc", "--print", "sysroot"], directory).strip())
    version = run(["rustc", "--version"], directory).split()[1]
    page = sysroot / "share" / "doc" / "rust" / "COPYRIGHT-library.html"
    if not page.is_file():
        raise NoticeError(f"the Rust toolchain has no {page}: the notices of the standard library are missing")
    component = Component("Rust standard library", version, "Toolchain and system libraries", "framework")
    component.tree = parse_expression("(MIT OR Apache-2.0) AND Unicode-3.0")
    component.source = "https://github.com/rust-lang/rust"
    component.archive = f"https://github.com/rust-lang/rust/tree/{version}/library"
    component.purl = f"pkg:github/rust-lang/rust@{version}#library"
    component.holders = ["The Rust Project Developers (see https://thanks.rust-lang.org)"]
    component.note = "with the crates it is built from; the list of its toolchain also names those that only test it"
    component.texts = std_texts(page.read_text(encoding="utf-8"))
    if len(component.texts) < 3:
        raise NoticeError(f"{page} has a layout this script does not read")
    return component


def std_texts(page):
    """The texts of the toolchain's COPYRIGHT-library.html, crate by crate."""

    def plain(fragment):
        fragment = re.sub(r"<(br|/p|/div|/h\d|/li)[^>]*>", "\n", fragment)
        fragment = html.unescape(re.sub(r"<[^>]+>", "", fragment))
        lines = [re.sub(r"[ \t]+", " ", line).strip() for line in fragment.split("\n")]
        return re.sub(r"\n{3,}", "\n\n", "\n".join(lines)).strip()

    before, _, after = page.partition('<h2 id="out-of-tree-dependencies">')
    texts = [
        ("the library's own files", plain('<h2 id="longer-version">' + before.partition('<h2 id="longer-version">')[2]))
    ]
    crates = []
    for block in after.split("<h3>")[1:]:
        title = plain(block.partition("</h3>")[0]).lstrip("\U0001f4e6 ")
        licence = re.search(r"<b>License:</b>(.*?)</p>", block, re.S)
        authors = re.search(r"<b>Authors:</b>(.*?)</p>", block, re.S)
        line = f"{title} ({plain(licence[1]) if licence else 'see its text'})"
        if authors and plain(authors[1]):
            line += f", by {plain(authors[1])}"
        crates.append(line)
        for label, text in re.findall(r"<code>([^<]*)</code></summary>\s*<pre>(.*?)</pre>", block, re.S):
            texts.append((f"{title}: {html.unescape(label)}", clean_text(html.unescape(text))))
    if crates:
        texts.insert(1, ("its crates", "Crates of the Rust standard library:\n\n" + "\n".join(crates)))
    return texts


# ---------------------------------------------------------------------------
# What a repository embeds (its third_party.json)
# ---------------------------------------------------------------------------


def included_files(root):
    """The files that `include_bytes!` and `include_str!` put in the binary."""
    found = set()
    for source in sorted((root / "src").rglob("*.rs")) if (root / "src").is_dir() else []:
        if re.match(r"tests?([._]|$)", source.name) or "tests" in source.relative_to(root).parts:
            continue
        text = source.read_text(encoding="utf-8", errors="replace")
        # The test module of a file ends it; its fixtures are in no product.
        tests = re.search(r"^#\[cfg\(test\)\]\s*\n(?:#\[[^\n]*\n)*(?:pub(?:\([^)]*\))? )?mod \w+ \{", text, re.M)
        if tests:
            text = text[: tests.start()]
        for name in re.findall(r"include_(?:bytes|str)!\(\s*\"([^\"]+)\"\s*,?\s*\)", text):
            path = Path(os.path.normpath(source.parent / name))
            if root in path.parents:
                found.add(path.relative_to(root).as_posix())
        for name in re.findall(
            r"include_(?:bytes|str)!\(\s*concat!\(\s*env!\(\"CARGO_MANIFEST_DIR\"\)\s*,\s*\"/?([^\"]+)\"", text
        ):
            found.add(name)
    # A source that reads a source does it in a test, and so are the fixtures.
    return {n for n in found if not n.endswith(".rs") and not {"tests", "fixtures", "testdata"} & set(n.split("/"))}


def embedded_files(root, rules):
    """The data files of a repository that reach a product.

    `scan` of third_party.json gives the places as glob patterns; the files
    the Rust sources include are found without it.
    """
    root = Path(root).resolve()
    found = included_files(root)
    for pattern in rules.get("scan", []):
        found |= {p.relative_to(root).as_posix() for p in root.glob(pattern) if p.is_file() and p.name != ".DS_Store"}
    return sorted(found - set(rules.get("generated", [])))


def matches(name, patterns):
    return any(fnmatch.fnmatchcase(name, pattern) for pattern in patterns)


def embedded_text(path):
    """The text of an embedded file, read through the encoding of our own ones.

    tools/encode_cloud_fallback.py of flodbadd writes them: gzip, then XOR.
    """
    raw = path.read_bytes()
    plain = raw.translate(bytes(byte ^ 0xA7 for byte in range(256)))
    if plain[:2] == b"\x1f\x8b":
        raw = gzip.decompress(plain)
    return raw.decode("utf-8", errors="replace")


def check_repository(root, rules):
    """The problems of a repository's third_party.json, as messages."""
    root = Path(root).resolve()
    problems = []
    listed = {}
    for entry in rules.get("components", []):
        for pattern in entry.get("files", []):
            listed[pattern] = entry["name"]
        for name in entry.get("license_files", []):
            if not (root / name).is_file():
                problems.append(f"{entry['name']}: its licence file {name} is gone")
        for name, mark in entry.get("holds", {}).items():
            if not (root / name).is_file() or mark not in embedded_text(root / name):
                problems.append(
                    f"{entry['name']}: {name} does not contain {mark!r}, so its data comes from elsewhere: name its "
                    "real source here"
                )
    for pattern in rules.get("own", {}):
        listed[pattern] = "our own data"
    names = embedded_files(root, rules)
    for pattern, owner in sorted(listed.items()):
        if not matches_any(pattern, names) and not any(p.is_file() for p in root.glob(pattern)):
            problems.append(f"{owner}: no file matches {pattern}; when the data is gone, remove its entry")
    for name in names:
        if not matches(name, listed):
            problems.append(
                f"{name} is embedded and not listed: add it under `components` with its licence and its source, or "
                "under `own` when it is our own work"
            )
    return problems


def matches_any(pattern, names):
    return any(fnmatch.fnmatchcase(name, pattern) for name in names)


def applies(entry, context):
    """Whether an entry of a maintained list is about this product."""
    if entry.get("id") in context["asked"]:
        return True
    when = entry.get("when", {})
    if when.get("asked"):
        return False
    return (
        ("targets" not in when or any(matches(t, when["targets"]) for t in context["targets"]))
        and ("crates" not in when or any(c in context["crates"] for c in when["crates"]))
        and ("platforms" not in when or context["platform"] in when["platforms"])
        and ("pub" not in when or any(p in context["pub"] for p in when["pub"]))
    )


def version_in(place, root, versions, who):
    """The version that a file declares: of a crate, of a pub package, or of the repository itself."""
    owner = "crate " + place["crate"] if "crate" in place else "pub package " + place["pub"] if "pub" in place else ""
    directory = versions.get("directory of " + owner) if owner else root
    paths = sorted(Path(directory).glob(place["file"])) if directory else []
    found = re.findall(place["pattern"], paths[0].read_text(encoding="utf-8", errors="replace"), re.M) if paths else []
    if not found:
        raise NoticeError(f"{who}: no version in {place['file']} of {owner or 'the repository'}")
    return ".".join(".".join(one) if isinstance(one, tuple) else one for one in found)


def listed_component(entry, root, known, versions):
    """The component that an entry of a maintained list describes."""
    who = f"component {entry['name']}"
    version = entry.get("version", "")
    if "version_in" in entry and versions:
        version = version_in(entry["version_in"], root, versions, who)
    if entry.get("id") in versions and versions[entry["id"]]:
        version = versions[entry["id"]]
    if entry.get("needs_version") and not version:
        raise NoticeError(f"{who}: give its version with --with {entry['id']}=VERSION")
    component = Component(
        entry["name"], version, entry.get("group", "Embedded data and other components"), entry.get("type", "library")
    )
    component.source = entry.get("source", "")
    component.archive = entry.get("archive", "").replace("{version}", version)
    if "archives" in entry and versions:  # sources without an address that follows from the version
        if version not in entry["archives"]:
            raise NoticeError(f"{who}: `archives` has no address for the source of version {version}")
        component.archive = entry["archives"][version]
    notes = [entry.get("note", "").replace("{version}", version)]
    if entry.get("in_crate") in versions:  # data without a version of its own
        notes.append(f"as it is in {entry['in_crate']} {versions[entry['in_crate']]}")
    component.note = "; ".join(n for n in notes if n)
    component.purl = entry.get("purl", "").replace("{version}", quote(version))
    component.sha256 = entry.get("sha256", "")
    component.cpe = entry.get("cpe", "").replace("{version}", version)
    component.holders = list(entry.get("copyright", []))
    if entry.get("license"):
        component.tree = known.expression(entry["license"], who)
    elif entry.get("license_name"):
        component.license_name = entry["license_name"]
    else:
        raise NoticeError(f"{who}: no licence")
    for name in entry.get("license_files", []):
        path = Path(root) / name
        if not path.is_file():
            raise NoticeError(f"{who}: its licence file {name} is missing")
        component.texts.append((path.name, clean_text(path.read_bytes())))
    if entry.get("text"):
        text = entry["text"]
        component.texts.append(("notice", clean_text("\n".join(text) if isinstance(text, list) else text)))
    elif not component.texts and component.tree:
        add_standard_texts(component, known, component.holders, None, who)
    if not component.texts:
        raise NoticeError(f"{who}: no licence text")
    # A `text` is what somebody wrote after reading the licence; a file may be another one's.
    missing = licences_without_text(component.tree, component.texts) if component.tree and not entry.get("text") else []
    if missing:
        raise NoticeError(f"{who}: its licence files have no text of {' and '.join(missing)}")
    return component


# ---------------------------------------------------------------------------
# The Flutter app
# ---------------------------------------------------------------------------


def uri_path(uri, base):
    if uri.startswith("file:"):
        path = unquote(urlparse(uri).path)
        return Path(path[1:] if re.match(r"^/[A-Za-z]:", path) else path)  # file:///C:/...
    return Path(os.path.normpath(base / unquote(uri)))


def pub_packages(app):
    """{name: (version, directory)} of what the app uses at run time."""
    tool = Path(app).resolve() / ".dart_tool"
    graph = load_json(tool / "package_graph.json")
    places = {p["name"]: uri_path(p["rootUri"], tool) for p in load_json(tool / "package_config.json")["packages"]}
    packages = {p["name"]: p for p in graph["packages"]}
    found, queue = {}, [d for root in graph["roots"] for d in packages[root]["dependencies"]]
    while queue:
        name = queue.pop()
        if name not in found:
            found[name] = (packages[name]["version"], places[name])
            queue.extend(packages[name]["dependencies"])
    return found


def pub_licence(text):
    """The SPDX expression of a LICENSE file: pub has no licence field."""
    words = " ".join(text.lower().split())
    found = [
        ident
        for ident, marks in (
            ("MPL-2.0", ("mozilla public license version 2.0",)),
            ("Apache-2.0", ("apache license version 2.0",)),
            ("BSD-3-Clause", ("redistribution and use in source and binary forms", "endorse or promote products")),
            ("MIT", ("permission is hereby granted, free of charge, to any person obtaining a copy",)),
            ("Zlib", ("altered source versions must be plainly marked",)),
            ("BSL-1.0", ("boost software license",)),
        )
        if all(mark in words for mark in marks)
    ]
    if not found and "redistribution and use in source and binary forms" in words:
        found = ["BSD-2-Clause"]
    return " AND ".join(found)


def pub_components(packages, known, licences):
    """The components of the pub packages, and the problems of those left out."""
    components, problems = [], []
    for name, (version, directory) in sorted(packages.items()):
        who = f"pub package {name} {version}"
        sdk = name == "sky_engine" or directory.parent.parent.name == "flutter" or version == "0.0.0"
        component = Component(name, "" if sdk else version, "Flutter SDK" if sdk else "Dart packages")
        files = []
        if directory.is_dir():
            # The SDK's own packages lie among the rest of its sources.
            files = [p for p in sorted(directory.iterdir()) if is_license_file(p)] if sdk else license_files(directory)
        if not files and sdk and "flutter" in packages:
            files = [packages["flutter"][1] / "LICENSE"]
        places = [(p, p.relative_to(directory).as_posix() if directory in p.parents else p.name) for p in files]
        texts = [(place, clean_text(p.read_bytes())) for p, place in places if p.is_file()]
        component.texts = [t for t in texts if t[1]]
        if not component.texts:
            problems.append(f"{who} has no licence file: {directory}")
            continue
        listed = licences.get(name)
        if name == "sky_engine":
            component.name = "Flutter engine (sky_engine)"
            component.license_name = "BSD-3-Clause, with the licences of its parts in its text"
        elif isinstance(listed, dict):
            component.license_name = listed["license_name"]
        else:
            own = [text for place, text in component.texts if "/" not in place]
            ident = listed or pub_licence("\n".join(own or [text for _, text in component.texts]))
            if not ident:
                problems.append(
                    f"{who}: a licence this script does not recognise: name it in `pub_licenses` of third_party.json"
                )
                continue
            component.tree = known.expression(ident, who)
        if not sdk:
            component.texts += source_notices(directory, component.texts)
        if sdk:
            component.source = "https://github.com/flutter/flutter"
            component.purl = f"pkg:github/flutter/flutter#{quote(name)}"
        else:
            component.source = f"https://pub.dev/packages/{name}"
            component.archive = f"https://pub.dev/api/archives/{name}-{version}.tar.gz"
            component.purl = f"pkg:pub/{quote(name)}@{quote(version, safe='.-')}"
        components.append(component)
    problems += [
        f"pub package {name} is in `pub_licenses` of third_party.json and not in the app: remove its entry"
        for name in sorted(set(licences) - set(packages))
    ]
    return components, problems


def plugin_libraries(packages, app):
    """What the plugins' build files ask of the platforms' package managers.

    {(manager, name)}, without a build: the pull request that adds a native
    library fails, not the release that ships it. What those libraries bring
    along is only known after the build (`--resolved`).
    """
    places = [(name, directory) for name, (_, directory) in sorted(packages.items())]
    places.append(("the app", Path(app) / "android" / "app"))
    found = {}
    for owner, directory in places:
        gradle = list(directory.glob("android/build.gradle*")) + (
            list(directory.glob("build.gradle*")) if owner == "the app" else []
        )
        for path in gradle:
            text = re.sub(r"//.*", "", path.read_text(encoding="utf-8", errors="replace"))
            for name in re.findall(
                r"\b(?:api|implementation|runtimeOnly|coreLibraryDesugaring)\b[\s(]*[\"']([\w.-]+:[\w.-]+)", text
            ):
                found.setdefault(("maven", name), owner)
        for path in [p for d in ("ios", "macos", "darwin") for p in sorted(directory.glob(f"{d}/*.podspec"))]:
            for name in re.findall(
                r"\.dependency\s+['\"]([^'\"/]+)", path.read_text(encoding="utf-8", errors="replace")
            ):
                if name not in ("Flutter", "FlutterMacOS"):
                    found.setdefault(("pods", name), owner)
        for path in [p for d in ("ios", "macos", "darwin") for p in sorted(directory.glob(f"{d}/*/Package.swift"))]:
            for name in re.findall(
                r"\.package\(\s*url:\s*\"([^\"]+)\"", path.read_text(encoding="utf-8", errors="replace")
            ):
                found.setdefault(("swift", re.sub(r"\.git$", "", name).rsplit("/", 1)[-1].lower()), owner)
        for path in sorted(directory.glob("*/CMakeLists.txt")) + sorted(directory.glob("*/*.cmake")):
            text = path.read_text(encoding="utf-8", errors="replace")
            for name in re.findall(r"^\s*FetchContent_Declare\(\s*([\w.-]+)", text, re.M | re.I):
                found.setdefault(("cmake", name), owner)
    return found


def resolved_libraries(path):
    """(manager, [(name, version)]) of a file a package manager wrote."""
    path = Path(path)
    if path.name == "Podfile.lock":
        text = path.read_text(encoding="utf-8").partition("PODS:\n")[2].partition("\n\n")[0]
        found = re.findall(r"^  - \"?([^\s\"/(]+)[^\s\"(]*\"? \(([^)]+)\)", text, re.M)
        return "pods", sorted(set(found))
    if path.name == "Package.resolved":
        pins = load_json(path)
        pins = pins.get("pins") or pins.get("object", {}).get("pins", [])
        return "swift", sorted(
            ((p.get("identity") or p["package"]).lower(), p["state"].get("version") or p["state"].get("revision", ""))
            for p in pins
        )
    if path.name == "gradle.lockfile":
        lines = re.findall(r"^([\w.-]+:[\w.-]+):([^\s:=]+)=(\S+)$", path.read_text(encoding="utf-8"), re.M)
        shipped = {"releaseRuntimeClasspath", "coreLibraryDesugaring"}
        return "maven", sorted((name, version) for name, version, used in lines if shipped & set(used.split(",")))
    return "maven", maven_libraries(path)


def maven_libraries(path):
    """The libraries that an Android bundle declares (its dependencies.pb)."""

    def varint(blob, position):
        shift = value = 0
        while True:
            byte = blob[position]
            position += 1
            value |= (byte & 0x7F) << shift
            if byte < 0x80:
                return value, position
            shift += 7

    def fields(blob):
        position = 0
        while position < len(blob):
            tag, position = varint(blob, position)
            if tag & 7 == 0:
                value, position = varint(blob, position)
            elif tag & 7 == 2:
                length, position = varint(blob, position)
                value, position = blob[position : position + length], position + length
            else:
                raise NoticeError(f"{path} is not the dependency list of an Android bundle")
            yield tag >> 3, value

    found = set()
    for number, library in fields(Path(path).read_bytes()):
        for inner, maven in fields(library) if number == 1 else ():
            if inner == 1:
                values = {n: v.decode("utf-8") for n, v in fields(maven) if isinstance(v, bytes)}
                found.add((f"{values[1]}:{values[2]}", values.get(5, "")))
    if not found:
        raise NoticeError(f"{path} names no library")
    return sorted(found)


def provider(entries, manager, name):
    """The listed component that a platform library belongs to."""
    for entry in entries:
        if matches(name, entry.get("provides", {}).get(manager, [])):
            return entry
    return None


def check_plugins(packages, app, rules):
    """The problems of `provides`, for what the plugins ask for."""
    entries = rules.get("components", []) + rules.get("platform_libraries_without_notice", [])
    return [
        f"{owner} needs the {manager} library {name}: add it to `provides` of a component of third_party.json, with its licence"
        for (manager, name), owner in sorted(plugin_libraries(packages, app).items())
        if provider(entries, manager, name) is None and not (manager == "pods" and name in packages)
    ]


def add_resolved(product, paths, rules, packages, known, versions, root):
    """The exact platform libraries of a build, from its lock files."""
    entries = rules.get("components", [])
    without = rules.get("platform_libraries_without_notice", [])
    problems = []
    for path in paths:
        manager, found = resolved_libraries(path)
        if Path(path).name == "gradle.lockfile":
            # The whole list of the app, known before the build: what left it leaves ours.
            problems += [
                f"{entry['name']} provides maven libraries of which {path} names none: remove them from third_party.json"
                for entry in entries
                if entry.get("provides", {}).get("maven")
                and not any(matches(name, entry["provides"]["maven"]) for name, _ in found)
            ]
        for name, version in found:
            if manager == "pods" and (name in packages or name in ("Flutter", "FlutterMacOS")):
                continue
            entry = provider(entries, manager, name)
            if entry is None:
                if provider(without, manager, name) is None:
                    problems.append(
                        f"the build has the {manager} library {name} {version}, which no component `provides` ({path})"
                    )
                continue
            component = listed_component({**entry, "name": name, "id": None, "version": version}, root, known, versions)
            component.group = "Platform libraries"
            component.note = f"part of {entry['name']}"
            kind = {"pods": "cocoapods", "swift": "swift", "maven": "maven"}[manager]
            component.purl = f"pkg:{kind}/{name.replace(':', '/')}@{quote(version)}"
            product.resolved.append(component)
    return problems


# ---------------------------------------------------------------------------
# A product
# ---------------------------------------------------------------------------


class Product:
    def __init__(self, name, version, targets, platform):
        self.name = name
        self.version = version
        self.targets = targets
        self.platform = platform
        self.components = {}
        self.edges = {}  # ref: set of refs
        self.roots = set()  # refs
        self.notices = []
        self.resolved = []  # exact platform libraries: for the SBOM

    def add(self, component):
        """Adds a component; the same one met again is linked when either is."""
        known = self.components.setdefault(component.key, component)
        known.build_only = known.build_only and component.build_only
        return known

    def third_party(self):
        return sorted((c for c in self.components.values() if not c.first_party), key=lambda c: c.key)


def parse_crate(spec):
    """`path[,features=a+b][,no-default-features]`"""
    path, *options = spec.split(",")
    features, defaults = "", True
    for option in options:
        if option.startswith("features="):
            features = option[len("features=") :].replace("+", ",")
        elif option == "no-default-features":
            defaults = False
        else:
            raise NoticeError(f"--crate {spec}: unknown option {option!r}")
    return path, features, defaults


def platform_of(targets):
    for mark, name in (
        ("-apple-ios", "ios"),
        ("-apple-darwin", "macos"),
        ("-windows-", "windows"),
        ("-android", "android"),
        ("-linux-", "linux"),
    ):
        if any(mark in target for target in targets):
            return name
    raise NoticeError("no --target, and no --platform")


def collect(args, known):
    platform = args.platform or platform_of(args.target)
    product = Product(args.product, args.version, sorted(args.target), platform)
    asked = dict(w.partition("=")[::2] for w in args.with_component)
    versions = dict(asked)
    crates, repositories, packages, problems = set(), {}, {}, []

    def repository(root, required=False):
        path = Path(root).resolve() / "third_party.json"
        if required and not path.is_file():
            raise NoticeError(f"{root} has no third_party.json")
        # Without the file, a crate of ours embeds nothing: the check says so.
        repositories.setdefault(path.parent, load_json(path) if path.is_file() else {})

    manifests = [parse_crate(spec) for spec in args.crate]
    if args.flutter:
        repository(args.flutter, required=True)
        packages = pub_packages(args.flutter)
        versions.update({f"directory of pub package {name}": str(d) for name, (_, d) in packages.items()})
        rules = repositories[Path(args.flutter).resolve()]
        components, problems = pub_components(packages, known, rules.get("pub_licenses", {}))
        for component in components:
            product.add(component)
        # Plugins that build a Rust library of their own.
        manifests += [
            (d / "rust", "", True) for _, d in sorted(packages.values()) if (d / "rust" / "Cargo.toml").is_file()
        ]

    for manifest, features, defaults in manifests:
        plugin = args.flutter and Path(manifest).parent in [d for _, d in packages.values()]
        for target in args.target:
            graph = Graph(manifest, target, features, defaults, locked=bool(plugin) or not args.unlocked)
            problems += check_native([graph.nodes[n] for n in graph.linked], known)
            refs = {}
            for node, package in sorted(graph.nodes.items()):
                if plugin and node in graph.roots:
                    # The plugin itself is in the list already, as a pub package.
                    component = product.add(plugin_root(package, packages, product))
                else:
                    try:
                        component = crate_component(package, graph.checksums.get(node[:2]), known)
                    except NoticeError as error:
                        problems.append(str(error))
                        component = Component(*node[:2])
                    component.build_only = node not in graph.linked
                    component = product.add(component)
                refs[node] = component.ref
                versions.setdefault(package["name"], package["version"])
                versions.setdefault("directory of crate " + package["name"], str(Path(package["manifest_path"]).parent))
                if node in graph.linked:
                    crates.add(package["name"])
                if component.first_party:
                    repository(Path(package["manifest_path"]).parent)
            for node, children in graph.edges.items():
                product.edges.setdefault(refs[node], set()).update(refs[c] for c in children)
            product.roots |= {refs[n] for n in graph.roots}
        if not plugin or not args.crate:
            product.add(rust_std_component(Path(manifest) if Path(manifest).is_dir() else Path(manifest).parent))
    for root in args.repository:
        repository(root, required=True)

    context = {"asked": asked, "targets": args.target, "crates": crates, "platform": platform, "pub": packages}
    ids, unused = set(), set(args.without)
    lists = [(known.directory, {"components": known.components, "notices": known.notices})] + sorted(
        repositories.items()
    )
    for root, rules in lists:
        app = args.flutter and root == Path(args.flutter).resolve()
        found = [] if root == known.directory else check_repository(root, rules)
        if app:
            found += check_plugins(packages, args.flutter, rules)
        ids |= {entry["id"] for entry in rules.get("components", []) if "id" in entry}
        for entry in rules.get("components", []):
            if applies(entry, context):
                if entry.get("id") in unused:
                    unused.discard(entry["id"])
                    continue
                try:
                    product.add(listed_component(entry, root, known, versions))
                except NoticeError as error:
                    found.append(str(error))
        product.notices += [n for n in rules.get("notices", []) if applies(n, context)]
        if app:
            found += add_resolved(product, args.resolved, rules, packages, known, versions, root)
        name = "components.json" if root == known.directory else f"{root.name}/third_party.json"
        problems += [f"{name}: {one}" for one in found]
    problems += [f"--with {one}: no maintained list has that id" for one in sorted(set(asked) - ids)]
    problems += [f"--without {one}: this product does not have it" for one in sorted(unused)]
    names = {c.name for c in product.components.values()}
    problems += [f"{name} is expected in this product and is not there" for name in args.expect if name not in names]
    problems += check_source_offers(product, known)
    if problems:
        unique = sorted(set(problems))
        raise NoticeError(f"{len(unique)} problem(s)\n  " + "\n  ".join(unique))
    return product


def plugin_root(package, packages, product):
    name = package["name"]
    if name not in packages:
        raise NoticeError(f"the Rust library {name} of a plugin has another name than its pub package")
    return next(c for c in product.components.values() if c.name == name and c.group == "Dart packages")


def check_source_offers(product, known):
    """The components whose licence asks for the source and that do not say where it is."""
    problems = []
    for component in product.third_party():
        for licence in known.source_licenses if component.tree else ():
            if requires(component.tree, licence):
                if component.name not in known.sources:
                    problems.append(
                        f"{component.title} is under {licence}, which asks us to say where its source is: add it to "
                        "`source_available_from` of components.json"
                    )
                if not component.archive:
                    problems.append(f"{component.title}: no address for the source of this version")
    return problems


# ---------------------------------------------------------------------------
# Output
# ---------------------------------------------------------------------------


class Texts:
    """The licence texts of a product, each one once."""

    def __init__(self, components):
        self.numbers = {}
        self.entries = []  # [text, [(component title, label)]]
        for component in components:
            for label, text in component.texts:
                key = text_key(text)
                if key not in self.numbers:
                    self.numbers[key] = len(self.entries) + 1
                    self.entries.append([text, []])
                self.entries[self.numbers[key] - 1][1].append((component.title, label))

    def of(self, component):
        found = []
        for _, text in component.texts:
            number = self.numbers[text_key(text)]
            if number not in found:
                found.append(number)
        return found


def wrapped(text, first="", then=None):
    return textwrap.wrap(
        text,
        WIDTH,
        initial_indent=first,
        subsequent_indent=first if then is None else then,
        break_long_words=False,
        break_on_hyphens=False,
    )


def notice_text(notice):
    return "\n".join(notice["text"]) if isinstance(notice["text"], list) else notice["text"]


def render_notices(product, known):
    components = product.third_party()
    texts = Texts(components)
    offers = [c for c in components if c.tree and any(requires(c.tree, one) for one in known.source_licenses)]
    out = [f"Third-party notices for {product.name} {product.version}", ""]
    if product.targets:
        out += [f"Built for: {', '.join(product.targets)}", ""]
    out += wrapped(
        "This product contains the third-party software and data listed here. Each component stays under its own "
        "licence, whose text is in the last part of this file. A number in brackets is the number of a text there."
    )
    out += ["", "Contents", "  1. Components", "  2. Other notices", "  3. Source code", "  4. Licence texts", ""]
    out += ["=" * WIDTH, "1. Components", "=" * WIDTH]
    group = None
    for component in components:
        if component.group != group:
            group = component.group
            count = sum(1 for c in components if c.group == group)
            out += ["", f"{group} ({count})", "-" * WIDTH]
        numbers = " ".join(f"[{n}]" for n in texts.of(component)[:12])
        more = len(texts.of(component)) - 12
        out.append(f"{component.title}: {component.licence} {numbers}" + (f" and {more} more" if more > 0 else ""))
        if component.source:
            out.append(f"    {component.source}")
        for holder in component.holders:
            out += wrapped(holder, "    ")
        note = component.note
        if component.build_only:
            note = "used by the compiler during the build" + (f"; {note}" if note else "")
        if note:
            out += wrapped(note, "    ")
    out += ["", "=" * WIDTH, "2. Other notices", "=" * WIDTH, ""]
    for notice in product.notices:
        out += [notice["title"], "", notice_text(notice), ""]
    if not product.notices:
        out += ["None.", ""]
    out += ["=" * WIDTH, "3. Source code", "=" * WIDTH, ""]
    if offers:
        out += wrapped(
            "The licences of these components ask that the people who receive them can get their source code. It is "
            "published, at no charge, at these addresses. We use these components as published there, unless the list "
            "of components says otherwise."
        ) + [""]
        for component in offers:
            out += [
                f"{component.title} ({component.licence})",
                f"    this version: {component.archive}",
                f"    the project:  {known.sources[component.name]}",
            ]
    else:
        out.append("No component of this product asks for it.")
    out += ["", "=" * WIDTH, "4. Licence texts", "=" * WIDTH, ""]
    for number, (text, users) in enumerate(texts.entries, 1):
        names = []
        for title, label in users:
            name = f"{title} ({label})"
            if name not in names:
                names.append(name)
        out += ["-" * WIDTH] + wrapped(f"[{number}] " + ", ".join(names), "", "    ") + ["-" * WIDTH, "", text, ""]
    return "\n".join(out).rstrip("\n") + "\n"


def shown_by_flutter(component):
    """Which file of this pub package Flutter's own licence page shows under its name.

    Flutter reads NOTICES, else LICENSE, and no other file. In a file of
    several licences, 80 dashes apart, it takes the first lines of each part
    for the package names: where the file does not follow that rule, the page
    never names the package.
    """
    files = dict(component.texts)
    name = next((one for one in ("NOTICES", "LICENSE") if one in files), None)
    parts = files[name].split(f"\n{FLUTTER_SEPARATOR}\n") if name else []
    named = len(parts) == 1 or any(component.name in part.partition("\n\n")[0].split("\n") for part in parts)
    return name if named else None


def render_registry(product, known):
    """Flutter's own format of licences (its asset NOTICES), for the app.

    Without the SDK and the files of the pub packages that Flutter shows by itself.
    """
    entries = {}
    for component in product.third_party():
        shown = shown_by_flutter(component) if component.group == "Dart packages" else None
        texts = [(name, text) for name, text in component.texts if name != shown]
        if component.group == "Flutter SDK" or not texts:
            continue
        own = []
        if component.note:
            own.append(component.note)
        own += component.holders
        # A paragraph a line: Flutter joins the lines of a paragraph.
        head = [component.title, f"Licence: {component.licence}", component.source, *own]
        if component.tree and any(requires(component.tree, one) for one in known.source_licenses):
            head.append(f"Source code of this version: {component.archive}")
        entries.setdefault(("\n\n".join(line for line in head if line),), set()).add(component.name)
        for _, text in texts:
            entries.setdefault((text_key(text), text), set()).add(component.name)
    for notice in product.notices:
        entries.setdefault((notice_text(notice),), set()).add(notice["title"])
    blocks = []
    for key, names in entries.items():
        # A line of 80 dashes is Flutter's separator: none may be inside a text.
        text = re.sub(r"^-{80}$", "-" * 79, key[-1], flags=re.M)
        blocks.append((len(key), sorted(names, key=str.lower), text))
    # What a component is, then the texts: Flutter keeps this order.
    blocks.sort(key=lambda b: (b[0], [n.lower() for n in b[1]], b[2]))
    return f"\n{FLUTTER_SEPARATOR}\n".join("\n".join(names) + "\n\n" + text for _, names, text in blocks) + "\n"


# Licences whose text Debian installs with every system (base-files).
DEBIAN_COMMON = {
    "Apache-2.0": "Apache-2.0",
    "MPL-2.0": "MPL-2.0",
    "CC0-1.0": "CC0-1.0",
    "GPL-2.0-only": "GPL-2",
    "LGPL-2.1-only": "LGPL-2.1",
    "LGPL-2.1-or-later": "LGPL-2.1",
}


def deb_expression(tree):
    """A licence expression in Debian's words: a comma ends the alternatives."""
    if isinstance(tree, str):
        return tree.replace(" WITH ", " with ")
    op, left, right = tree
    if op == "OR":
        return f"{deb_expression(left)} or {deb_expression(right)}"
    comma = "," if not isinstance(left, str) and left[0] == "OR" else ""
    if not isinstance(right, str) and right[0] == "OR":  # the alternatives first
        return (
            deb_expression(("AND", right, left))
            if not comma
            else f"{deb_expression(left)}, and {deb_expression(right)}"
        )
    return f"{deb_expression(left)}{comma} and {deb_expression(right)}"


def render_deb(product, known, own):
    """The Debian copyright file (machine-readable format 1.0).

    `own` is the package's own stanza: its copyright, licence name and text,
    and where the source is.
    """

    def word(text):
        return re.sub(r"[^A-Za-z0-9.+-]+", "-", text).strip("-")

    def body(text):
        return "\n".join(" " + line.rstrip() if line.strip() else " ." for line in text.split("\n"))

    out = [
        "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/",
        f"Upstream-Name: {product.name}",
        f"Source: {own['source']}",
        f"Comment: Third-party notices for {product.name} {product.version}.",
        " The programs of this package contain the components that are named below under",
        " vendor/. Their complete licence files are in third-party-notices.txt, beside",
        " this file.",
        "",
        "Files: *",
        f"Copyright: {own['copyright']}",
        f"License: {own['license']}",
        body(own["text"]),
    ]
    texts = {own["license"]: None}
    for component in product.third_party():
        if component.build_only:
            continue
        if component.tree:
            short = deb_expression(component.tree)
            for one in expression_ids(component.tree):
                texts.setdefault(one.replace(" WITH ", " with "), known.standard_text(one))
        else:
            short = word(component.license_name)
            texts.setdefault(short, component.texts[0][1])
        copyright = component.copyright or [f"the authors of {component.name}"]
        out += ["", f"Files: vendor/{word(component.title)}/*", f"Copyright: {copyright[0]}"]
        out += [f"  {line}" for line in copyright[1:]]
        out.append(f"License: {short}")
        if component.source:
            out.append(f"Comment: {component.source}")
    for short, text in sorted(texts.items()):
        if text is not None:
            common = DEBIAN_COMMON.get(short)
            if common:
                text = f"On Debian systems, the complete text is in /usr/share/common-licenses/{common}."
            out += ["", f"License: {short}", body(text)]
    return "\n".join(out) + "\n"


def render_sbom(product, timestamp):
    """CycloneDX 1.6. The serial number comes from the content."""
    components, refs = [], set()

    def licences(component):
        if component.first_party:
            return [{"expression": component.license_name}] if component.license_name else None
        if component.tree is None:
            return [{"license": {"name": component.license_name}}]
        if isinstance(component.tree, str) and " WITH " not in component.tree:
            return [{"license": {"id": component.tree}}]
        return [{"expression": component.licence}]

    everything = sorted(product.components.values(), key=lambda c: c.key) + sorted(
        product.resolved, key=lambda c: c.key
    )
    for component in everything:
        if component.ref in refs:
            continue
        refs.add(component.ref)
        entry = {"type": component.kind, "bom-ref": component.ref, "name": component.name}
        if component.first_party:
            entry["supplier"] = {"name": "EDAMAME Technologies"}
        if component.version:
            entry["version"] = component.version
        if component.note:
            entry["description"] = component.note
        entry["scope"] = "excluded" if component.build_only else "required"
        if component.sha256:
            entry["hashes"] = [{"alg": "SHA-256", "content": component.sha256}]
        if licences(component):
            entry["licenses"] = licences(component)
        if not component.first_party and component.copyright:
            entry["copyright"] = "\n".join(component.copyright[:40])
        if component.cpe:
            entry["cpe"] = component.cpe
        if component.purl:
            entry["purl"] = component.purl
        references = []
        if component.source:
            repository = re.match(r"https://(github|gitlab)\.com/", component.source)
            references.append({"type": "vcs" if repository else "website", "url": component.source})
        if component.archive:
            references.append({"type": "distribution", "url": component.archive})
        if references:
            entry["externalReferences"] = references
        components.append(entry)

    main = f"product:{quote(product.name)}@{quote(product.version)}"
    others = {c.ref for c in everything if c.ref not in product.edges}
    edges = {main: set(product.roots) | {r for r in others if not any(r in e for e in product.edges.values())}}
    edges.update(product.edges)
    dependencies = [{"ref": ref, "dependsOn": sorted(children)} for ref, children in sorted(edges.items())]
    metadata = {
        "tools": {"components": [{"type": "application", "name": "edamame-notices", "version": GENERATOR_VERSION}]},
        "component": {
            "type": "application",
            "bom-ref": main,
            "supplier": {"name": "EDAMAME Technologies"},
            "name": product.name,
            "version": product.version,
            "properties": [{"name": "edamame:target", "value": t} for t in product.targets],
        },
        "supplier": {"name": "EDAMAME Technologies"},
    }
    if timestamp:
        metadata = {"timestamp": timestamp, **metadata}
    if not metadata["component"]["properties"]:
        del metadata["component"]["properties"]
    content = {"metadata": metadata, "components": components, "dependencies": dependencies}
    digest = hashlib.sha256(json.dumps(content, sort_keys=True).encode()).hexdigest()
    bom = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, digest)}",
        "version": 1,
        **content,
    }
    return json.dumps(bom, indent=1, ensure_ascii=False) + "\n"


def commit_time(directory):
    """The time of the commit that is built, so that a rebuild gives the same file."""
    epoch = os.environ.get("SOURCE_DATE_EPOCH", "")
    if not epoch:
        result = subprocess.run(
            ["git", "-C", str(directory), "log", "-1", "--format=%ct"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        epoch = result.stdout.decode().strip()
    if not epoch.isdigit():
        return ""
    return datetime.datetime.fromtimestamp(int(epoch), datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def write(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))
    print(f"wrote {path} ({len(text.encode('utf-8'))} bytes)")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def generate(args):
    known = Known()
    product = collect(args, known)
    third = product.third_party()
    print(
        f"{product.name} {product.version}: {len(third)} third-party components "
        f"({sum(1 for c in third if c.build_only)} used only by the build), "
        f"{sum(1 for c in product.components.values() if c.first_party)} of our own"
    )
    if args.notices:
        write(args.notices, render_notices(product, known))
    if args.registry:
        write(args.registry, render_registry(product, known))
    if args.sbom:
        built = args.flutter or (parse_crate(args.crate[0])[0] if args.crate else args.repository[0])
        write(args.sbom, render_sbom(product, commit_time(built)))
    if args.deb_copyright:
        own = {
            "copyright": "EDAMAME Technologies",
            "license": args.deb_license_name,
            "text": clean_text(Path(args.deb_license_file).read_bytes()),
            "source": args.deb_source,
        }
        write(args.deb_copyright, render_deb(product, known, own))
    return 0


def check(args):
    """The maintained lists against the repositories, without a build."""
    failed = 0
    known = Known()
    for problem in known.problems():
        print(f"components.json: {problem}")
        failed += 1
    for root in args.repository:
        root = Path(root).resolve()
        rules = load_json(root / "third_party.json")
        problems = check_repository(root, rules)
        for entry in rules.get("components", []):
            try:
                listed_component({**entry, "needs_version": False}, root, known, {})
            except NoticeError as error:
                problems.append(str(error))
        if (root / ".dart_tool" / "package_graph.json").is_file():
            packages = pub_packages(root)
            try:
                pub_components(packages, known, rules.get("pub_licenses", {}))
            except NoticeError as error:
                problems.append(str(error))
            problems += check_plugins(packages, root, rules)
        for problem in problems:
            print(f"{root.name}/third_party.json: {problem}")
        failed += len(problems)
        print(f"{root.name}: {len(embedded_files(root, rules))} embedded files, {len(problems)} problem(s)")
    return 1 if failed else 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    commands = parser.add_subparsers(dest="command", required=True)
    one = commands.add_parser("generate", help="write the notices and the SBOM of a product")
    one.add_argument("--product", required=True, help="the product's name")
    one.add_argument("--version", required=True)
    one.add_argument(
        "--crate", action="append", default=[], help="path[,features=a+b][,no-default-features]; repeatable"
    )
    one.add_argument("--target", action="append", default=[], help="Rust target of the build; repeatable")
    one.add_argument("--platform", help="macos, windows, linux, ios or android, when no --target says it")
    one.add_argument("--flutter", help="the directory of the Flutter app, after `flutter pub get`")
    one.add_argument(
        "--resolved",
        action="append",
        default=[],
        help="Podfile.lock, Package.resolved, gradle.lockfile or an app bundle's dependencies.pb",
    )
    one.add_argument("--repository", action="append", default=[], help="a directory whose third_party.json counts too")
    one.add_argument(
        "--with",
        dest="with_component",
        action="append",
        default=[],
        metavar="ID[=VERSION]",
        help="a listed component that only the packaging adds",
    )
    one.add_argument(
        "--without",
        action="append",
        default=[],
        metavar="ID",
        help="a listed component that this build takes from the system instead (musl in a dynamic build)",
    )
    one.add_argument("--expect", action="append", default=[], help="a component that must be there")
    one.add_argument("--unlocked", action="store_true", help="for a development tree with patched crates")
    one.add_argument("--notices")
    one.add_argument("--sbom")
    one.add_argument("--registry")
    one.add_argument("--deb-copyright")
    one.add_argument("--deb-license-file", help="the licence file of the package itself")
    one.add_argument("--deb-license-name", help="its short name")
    one.add_argument("--deb-source", default="https://github.com/edamametechnologies")
    one.set_defaults(run=generate)
    two = commands.add_parser("check", help="check the maintained lists of repositories")
    two.add_argument("repository", nargs="*")
    two.set_defaults(run=check)
    args = parser.parse_args(argv)
    if args.command == "generate" and args.deb_copyright and not (args.deb_license_file and args.deb_license_name):
        parser.error("--deb-copyright needs --deb-license-file and --deb-license-name")
    if args.command == "generate" and not (args.crate or args.flutter or args.repository):
        parser.error("nothing to read: --crate, --flutter or --repository")
    try:
        return args.run(args)
    except NoticeError as error:
        print(f"notices: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
