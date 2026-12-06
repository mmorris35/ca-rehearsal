#!/usr/bin/env python3
"""Twins for ci/neutral_names.py. They use a made-up list (never the real one), so no listed name
appears in this file."""
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(__file__))
import neutral_names as nn  # noqa: E402


def made_up_list():
    handle = tempfile.NamedTemporaryFile("w", delete=False, suffix=".sha256")
    handle.write("# test list\n")
    for name in ("zork", "acme widget"):
        handle.write(nn.entry_for(name) + "\n")
    handle.close()
    return nn.load(handle.name)


class Twins(unittest.TestCase):
    def setUp(self):
        self.words, self.multi = made_up_list()

    def hits(self, text):
        return nn.hits_in(text, self.words, self.multi)

    def test_a_single_word_is_refused_as_a_whole_token(self):
        # Mutant: compare raw text without lowercasing fails here.
        self.assertEqual(self.hits("Ask ZORK about it"), ["word"])

    def test_a_word_inside_an_ordinary_word_passes(self):
        # Mutant: substring match for single words ("bezorkle" refused) fails here.
        self.assertEqual(self.hits("bezorkle and zorkish are fine"), [])

    def test_a_multi_word_name_is_refused_joined_hyphenated_and_spaced(self):
        # Mutant: whole-token matching only for multi-word entries (joined form passes) fails here.
        for text in ("Acme Widget", "acme-widget", "AcmeWidget", "the acme_widget cli"):
            self.assertEqual(self.hits(text), ["multi"], text)

    def test_a_word_glued_into_an_identifier_is_refused(self):
        # Mutant: drop the case and digit boundary split (match whole tokens only) fails here.
        for text in ("ZorkPolicy", "ZORKBuddy", "zork2", "fetchZork", "let zork_count = 1"):
            self.assertEqual(self.hits(text), ["word"], text)

    def test_ordinary_words_that_contain_a_word_still_pass(self):
        # Mutant: substring matching inside a sub-token fails here.
        for text in ("bezorkle", "Zorkish", "BEZORKLE"):
            self.assertEqual(self.hits(text), [], text)

    def test_invisible_formatting_characters_do_not_hide_a_name(self):
        # Mutant: skip the Cf strip (a zero-width joiner splits the word) fails here.
        self.assertEqual(self.hits("zo‍r​k"), ["word"])

    def test_compatibility_forms_are_normalised(self):
        # Mutant: skip NFKC (full-width letters pass) fails here.
        self.assertEqual(self.hits("ｚｏｒｋ"), ["word"])

    def test_clean_text_passes(self):
        self.assertEqual(self.hits("Read-only Conditional Access rehearsal."), [])

    def test_entry_for_kinds(self):
        self.assertTrue(nn.entry_for("Zork").endswith(" 4 word"))
        self.assertTrue(nn.entry_for("Acme-Widget").endswith(" 10 multi"))


class RealList(unittest.TestCase):
    def test_the_real_list_loads_and_the_tree_is_clean(self):
        words, multi = nn.load()
        self.assertTrue(words and multi)
        self.assertEqual(nn.hits_in("Read-only Conditional Access rehearsal", words, multi), [])


if __name__ == "__main__":
    unittest.main()
