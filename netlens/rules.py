"""YAML detection rules over events.

A rule names the event type(s) it looks at and a `match` block:

    match:
      method: POST                  # equality (case-insensitive); a list means any of them
      host_is_ip: true
      path|re: '^/[0-9a-f]{16}\\.php$'
      text|contains: [password, cookies]
      bytes_down|gte: 1000000
      dest|in: $ip_check            # list from the `lists:` section; matches the domain and its subdomains
      any: [ {...}, {...} ]         # one of the blocks
      not: {...}

Rules with `requires: [rule ids]` and no event are correlation rules: they fire when all the listed rules fired
for the same actor.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field

import yaml

from .analyzer import Event, is_ip, reg_domain

HERE = os.path.dirname(os.path.abspath(__file__))
SEVERITIES = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}


@dataclass
class Rule:
    id: str
    name: str
    events: list[str]
    match: dict
    score: int
    severity: str = "medium"
    attack: list[str] = field(default_factory=list)
    role: str = ""
    behavior: str = ""
    family: str = ""
    requires: list[str] = field(default_factory=list)
    include_known_good: bool = False
    description: str = ""


@dataclass
class Hit:
    rule: Rule
    event: Event | None
    actor: str
    dest: str
    related: list = field(default_factory=list)    # correlation rules: one event of each rule they require


class RuleSet:
    def __init__(self, paths: list[str] | None = None):
        self.rules: list[Rule] = []
        self.lists: dict[str, list[str]] = {}
        for p in paths or [self.default_path()]:
            self.load(p)
        self._re_cache: dict[str, re.Pattern] = {}

    @staticmethod
    def default_path() -> str:
        return os.path.join(HERE, "rules", "default.yaml")

    def load(self, path: str) -> None:
        with open(path, encoding="utf-8") as fh:
            doc = yaml.safe_load(fh) or {}
        for name, items in (doc.get("lists") or {}).items():
            self.lists.setdefault(name, []).extend(str(x).lower() for x in items)
        for r in doc.get("rules") or []:
            ev = r.get("event", [])
            self.rules.append(Rule(
                id=r["id"], name=r["name"], events=[ev] if isinstance(ev, str) else list(ev),
                match=r.get("match") or {}, score=int(r.get("score", 0)), severity=r.get("severity", "medium"),
                attack=list(r.get("attack") or []), role=r.get("role", ""), behavior=r.get("behavior", ""),
                family=r.get("family", ""), requires=list(r.get("requires") or []),
                include_known_good=bool(r.get("include_known_good", False)), description=r.get("description", "")))

    # --- matching -----------------------------------------------------------------------------
    def known_good(self, dest: str) -> bool:
        if not dest or is_ip(dest):
            return False
        if dest.lower().startswith("wpad."):        # Windows proxy auto-discovery
            return True
        if self._in_list(dest, self.lists.get("user_hosting", [])):
            return False                             # anyone can rent a name there (VMs, web apps, buckets)
        return self._in_list(dest, self.lists.get("known_good", []))

    @staticmethod
    def _in_list(value: str, items: list[str]) -> bool:
        v = value.lower().rstrip(".")
        for it in items:
            if v == it or v.endswith("." + it) or (it.endswith("*") and v.startswith(it[:-1])):
                return True
        return False

    def _regex(self, pattern: str) -> re.Pattern:
        rx = self._re_cache.get(pattern)
        if rx is None:
            rx = self._re_cache[pattern] = re.compile(pattern, re.I | re.S)
        return rx

    def _cond(self, ctx: dict, key: str, want) -> bool:
        if key == "any":
            return any(self._block(ctx, b) for b in want)
        if key == "all":
            return all(self._block(ctx, b) for b in want)
        if key == "not":
            return not self._block(ctx, want)
        name, _, op = key.partition("|")
        value = ctx.get(name)
        values = value if isinstance(value, list) else [value]
        wants = want if isinstance(want, list) else [want]
        if isinstance(want, str) and want.startswith("$"):
            wants = self.lists.get(want[1:], [])
        if op == "in":
            return any(isinstance(v, str) and v and self._in_list(v, wants) for v in values)
        if op in ("gte", "lte", "gt", "lt"):
            try:
                v = float(value or 0)
            except (TypeError, ValueError):
                return False
            w = float(want)
            return {"gte": v >= w, "lte": v <= w, "gt": v > w, "lt": v < w}[op]
        if op == "count_gte":
            return len(value or []) >= int(want)
        if op == "has_all":
            have = {str(v).lower() for v in values}
            return all(str(w).lower() in have for w in wants)
        for v in values:
            if v is None:
                continue
            if isinstance(v, bool) or isinstance(want, bool):
                if any(v == w for w in wants):
                    return True
                continue
            s = str(v).lower()
            for w in wants:
                w = str(w)
                if op == "contains" and w.lower() in s:
                    return True
                if op == "startswith" and s.startswith(w.lower()):
                    return True
                if op == "endswith" and s.endswith(w.lower()):
                    return True
                if op == "re" and self._regex(w).search(str(v)):
                    return True
                if op == "" and s == w.lower():
                    return True
        return False

    def _block(self, ctx: dict, block: dict) -> bool:
        return all(self._cond(ctx, k, v) for k, v in block.items())

    def evaluate(self, events: list[Event]) -> list[Hit]:
        hits: list[Hit] = []
        by_type: dict[str, list[Rule]] = {}
        for r in self.rules:
            for t in r.events:
                by_type.setdefault(t, []).append(r)
        for ev in events:
            rules = by_type.get(ev.type)
            if not rules:
                continue
            kg = self.known_good(ev.dest)
            ctx = dict(ev.fields, type=ev.type, actor=ev.actor, dest=ev.dest,
                       dest_domain=reg_domain(ev.dest) if ev.dest and not is_ip(ev.dest) else "",
                       dest_is_ip=is_ip(ev.dest) if ev.dest else False, known_good=kg)
            for r in rules:
                if kg and not r.include_known_good:
                    continue
                if self._block(ctx, r.match):
                    hits.append(Hit(r, ev, ev.actor, ev.dest))
        # correlation rules
        fired: dict[str, set[str]] = {}
        first: dict[tuple[str, str], Hit] = {}
        for h in hits:
            fired.setdefault(h.actor, set()).add(h.rule.id)
            first.setdefault((h.actor, h.rule.id), h)
        for r in self.rules:
            if r.requires and not r.events:
                for actor, ids in fired.items():
                    if self._requires(r.requires, ids):
                        # the evidence: the first event of a rule of each group
                        rel = []
                        for item in r.requires:
                            for rid in (item if isinstance(item, list) else [item]):
                                h0 = first.get((actor, rid))
                                if h0 is not None and h0.event is not None:
                                    rel.append(h0.event)
                                    break
                        hits.append(Hit(r, None, actor, "", rel))
        return hits

    @staticmethod
    def _requires(req: list, ids: set[str]) -> bool:
        """Each entry is a rule id, or a list meaning 'any of these'."""
        for item in req:
            if isinstance(item, list):
                if not ids.intersection(item):
                    return False
            elif item not in ids:
                return False
        return True
