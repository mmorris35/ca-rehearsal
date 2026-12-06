#!/usr/bin/env python3
"""Neutral-name gate: refuse any listed name in the tree, the branch's commit messages, or given text.

The list is ci/denylist.sha256: one entry per line, "<sha256 hex> <letters-only length> <kind>", where
kind is "word" (one word) or "multi" (two or more words). The hashes are NOT secret: a short word is easy
to recover from its hash. They only keep the names out of the plain text of this repository.

Normalisation: NFKC, lowercase, invisible formatting characters (Unicode category Cf) removed.
- "word" entries match whole tokens only (a token is a run of letters and digits), so an ordinary word
  that merely contains a short entry is not refused.
- "multi" entries also match letters-only: every letter run joined with separators removed, and every
  window of the entry's length hashed, so joined and hyphenated spellings are caught.

Usage:
  neutral_names.py --tree [--commits RANGE]     check tracked files (and commit messages in RANGE)
  neutral_names.py --text FILE                  check one text file (for example a PR body)
  neutral_names.py --hash "some words"          print the entry line for a name (to add it to the list)
Exit 1 with one line per hit (file, line, entry kind); exit 0 when clean.
"""
import hashlib
import re
import subprocess
import sys
import unicodedata

LIST = "ci/denylist.sha256"
SELF = {LIST}


def clean(text):
    """NFKC and invisible formatting (Cf) characters removed; case kept."""
    text = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def norm(text):
    return clean(text).lower()


# Sub-token boundaries inside one token, found BEFORE lowercasing: lower-to-upper (fetchFoo), an
# upper run before an upper-lower pair (FOOBuddy), and letter-digit changes (foo2).
BOUNDARY = re.compile(r"(?<=[^\W\d_])(?=\d)|(?<=\d)(?=[^\W\d_])|(?<=[a-z])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])")


def word_tokens(text):
    """Whole tokens and their sub-tokens, lowercased."""
    out = []
    for token in re.findall(r"[^\W_]+", clean(text)):
        out.append(token.lower())
        parts = BOUNDARY.split(token)
        if len(parts) > 1:
            out.extend(part.lower() for part in parts if part)
    return out


def h(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def load(path=LIST):
    words, multi = set(), {}
    for line in open(path, encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        digest, length, kind = line.split()
        if kind == "word":
            words.add(digest)
        elif kind == "multi":
            multi.setdefault(int(length), set()).add(digest)
        else:
            raise SystemExit(f"{path}: unknown kind {kind!r}")
    return words, multi


def hits_in(text, words, multi):
    found = []
    t = norm(text)
    if any(h(token) in words for token in word_tokens(text)):
        found.append("word")
    letters = "".join(ch for ch in t if ch.isalpha())
    for length, digests in multi.items():
        for i in range(0, max(0, len(letters) - length + 1)):
            if h(letters[i:i + length]) in digests:
                found.append("multi")
                break
    return found


def entry_for(name):
    t = norm(name)
    parts = re.findall(r"[^\W_]+", t)
    if len(parts) == 1:
        return f"{h(parts[0])} {len(parts[0])} word"
    letters = "".join(ch for ch in t if ch.isalpha())
    return f"{h(letters)} {len(letters)} multi"


def main(argv):
    if len(argv) == 2 and argv[0] == "--hash":
        print(entry_for(argv[1]))
        return 0
    words, multi = load()
    bad = []
    if argv[:1] == ["--text"]:
        for n, line in enumerate(open(argv[1], encoding="utf-8", errors="replace"), 1):
            bad += [f"{argv[1]}:{n}: {k}" for k in hits_in(line, words, multi)]
    elif argv[:1] == ["--tree"]:
        files = subprocess.run(["git", "ls-files"], capture_output=True, text=True, check=True).stdout.split()
        for path in files:
            if path in SELF:
                continue
            bad += [f"{path}: (file name) {k}" for k in hits_in(path, words, multi)]
            try:
                content = open(path, encoding="utf-8").read()
            except (UnicodeDecodeError, IsADirectoryError):
                print(f"SKIPPED {path}: not UTF-8 text (only its file name was checked)")
                continue
            for n, line in enumerate(content.splitlines(), 1):
                bad += [f"{path}:{n}: {k}" for k in hits_in(line, words, multi)]
        if len(argv) == 3 and argv[1] == "--commits":
            log = subprocess.run(["git", "log", "--format=%H%n%an%n%ae%n%B%x00", argv[2]],
                                 capture_output=True, text=True, check=True).stdout
            for record in log.split("\x00"):
                if record.strip():
                    sha = record.strip().split("\n", 1)[0]
                    bad += [f"commit {sha[:12]}: {k}" for k in hits_in(record, words, multi)]
    else:
        print(__doc__)
        return 2
    for line in bad:
        print("REFUSED " + line)
    print(f"RESULT: {'FAIL' if bad else 'PASS'} ({len(bad)} hit(s))")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
