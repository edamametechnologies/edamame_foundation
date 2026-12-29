"""Every download a workflow makes with curl is tried again.

GitHub and the other servers the workflows download from answer 502 or 503
now and then. A curl without --retry then fails the job, and in the longer
workflows the whole run is started again for it. curl tries again only what
can pass by itself (a timeout, 408, 429, 5xx), never a 404.

Not downloads: a request whose answer goes to /dev/null (traffic a test makes
for the capture to see), and one a loop of the script tries again.
"""

import pathlib
import re
import unittest

WORKFLOWS = pathlib.Path(__file__).resolve().parent.parent / ".github" / "workflows"


def commands(text):
    """The lines of `text` without the comments, continued ones joined; with
    the number of the first."""
    number, start, held = 0, 0, ""
    for line in text.splitlines():
        number += 1
        if not held:
            start = number
        held += line.rstrip("\\") if line.endswith("\\") else line
        if line.endswith("\\"):
            continue
        if not held.lstrip().startswith("#"):
            yield start, re.sub(r"\s#.*", "", held)
        held = ""


# An address, or a variable that holds one: $url, "${ASSET_URL}", "$BASE/x",
# ${{ matrix.url }}.
ADDRESS = re.compile(r"https://|\$\{?\w*(?:url|base)\b|\$\{\{[^}]*\burl\b", re.I)
DISCARDED = re.compile(r"(?<!2)>\s*/dev/null|\s-o\s*/dev/null")


def tried_once(text):
    """The curl commands of `text` that download from an address only once."""
    return [
        (number, command.strip())
        for number, command in commands(text)
        for part in re.findall(r"(?<![\w.-])curl(?:\.exe)?\s+[-\"$h][^|;]*", command)
        if ADDRESS.search(part) and "--retry" not in part and not DISCARDED.search(part)
        and not re.search(r"\bif curl [^|;]*; then break;", command)
    ]


class WorkflowDownloads(unittest.TestCase):
    def test_every_download_is_tried_again(self):
        once = [
            f"{path.name}:{number}: {command}"
            for path in sorted(WORKFLOWS.glob("*.y*ml"))
            for number, command in tried_once(path.read_text(encoding="utf-8"))
        ]
        self.assertEqual(once, [], "add --retry 5 --retry-delay 5")

    def test_the_check_sees_what_it_looks_for(self):
        text = (
            "# curl https://a.example/comment\n"
            "curl -fsSL https://a.example/one -o one\n"
            "curl -fsSL \\\n  https://a.example/two | sh\n"
            "x=$(curl -sS --retry 3 https://a.example/three) || curl -sS https://a.example/four\n"
            "apk add curl bash # https://a.example/five\n"
            'curl -fsSL "$url" -o seven\n'
            'curl -L -o "$F" "${{ matrix.url }}" 2>/dev/null\n'
            'P=$(curl -fsSL "${BASE}/" | tail -1)\n'
            "curl -s https://a.example/ten > /dev/null || true\n"
            'if curl -fsSL -o "$OUT" "$URL"; then break; fi\n'
            'curl -fsSL --retry 5 "$URL" -o twelve\n'
        )
        self.assertEqual([number for number, _ in tried_once(text)], [2, 3, 5, 7, 8, 9])


if __name__ == "__main__":
    unittest.main()
