"""O(L) multi-pattern Aho-Corasick automaton for single-pass policy & injection scanning."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
from typing import Iterable


@dataclass(slots=True)
class PatternRule:
    """Policy rule bound to a terminal trie state."""

    phrase: str
    category: str
    severity: str
    whole_word: bool = True


@dataclass(slots=True)
class _TrieNode:
    children: dict[str, int] = field(default_factory=dict)
    fail: int = 0
    outputs: list[PatternRule] = field(default_factory=list)


class AhoCorasickAutomaton:
    """Deterministic multi-pattern matcher executing in O(text_len + matches) time."""

    def __init__(self, rules: Iterable[PatternRule]) -> None:
        self._nodes: list[_TrieNode] = [_TrieNode()]
        for rule in rules:
            self._insert(rule)
        self._build_failure_links()

    def _insert(self, rule: PatternRule) -> None:
        phrase = rule.phrase.strip().lower()
        if not phrase:
            return
        node_idx = 0
        for ch in phrase:
            nxt = self._nodes[node_idx].children.get(ch)
            if nxt is None:
                nxt = len(self._nodes)
                self._nodes[node_idx].children[ch] = nxt
                self._nodes.append(_TrieNode())
            node_idx = nxt
        self._nodes[node_idx].outputs.append(
            PatternRule(
                phrase=phrase,
                category=rule.category,
                severity=rule.severity,
                whole_word=rule.whole_word,
            )
        )

    def _build_failure_links(self) -> None:
        queue: deque[int] = deque()
        for nxt in self._nodes[0].children.values():
            self._nodes[nxt].fail = 0
            queue.append(nxt)

        while queue:
            curr = queue.popleft()
            for ch, nxt in self._nodes[curr].children.items():
                fail = self._nodes[curr].fail
                while fail != 0 and ch not in self._nodes[fail].children:
                    fail = self._nodes[fail].fail
                target = self._nodes[fail].children.get(ch, 0)
                self._nodes[nxt].fail = target
                if self._nodes[target].outputs:
                    self._nodes[nxt].outputs.extend(self._nodes[target].outputs)
                queue.append(nxt)

    def scan(self, text: str) -> list[tuple[int, int, PatternRule]]:
        """Return (start, end, rule) matches in one linear pass over normalized text."""
        matches: list[tuple[int, int, PatternRule]] = []
        n = len(text)
        state = 0
        nodes = self._nodes

        for idx, ch in enumerate(text):
            while state != 0 and ch not in nodes[state].children:
                state = nodes[state].fail
            state = nodes[state].children.get(ch, 0)
            outputs = nodes[state].outputs
            if outputs:
                for rule in outputs:
                    start = idx - len(rule.phrase) + 1
                    end = idx + 1
                    if rule.whole_word:
                        left_ok = start == 0 or not text[start - 1].isalnum()
                        right_ok = end == n or not text[end].isalnum()
                        if not (left_ok and right_ok):
                            continue
                    matches.append((start, end, rule))
        return matches
