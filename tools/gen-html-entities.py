#!/usr/bin/env python3
"""Writes modules/cfm_waf/src/entities.rs: HTML's named character references
(the WHATWG table, as Python's html.entities.html5 carries it), sorted by name.

  tools/gen-html-entities.py           rewrite it
  tools/gen-html-entities.py --check   fail when it is not what this writes (make lint)
"""
import html.entities
import os
import sys

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                   "modules", "cfm_waf", "src", "entities.rs")


def render():
    table = sorted((k.encode(), v) for k, v in html.entities.html5.items())
    short = max(len(k) for k, _ in table if not k.endswith(b";"))
    out = [
        "//! HTML's named character references (the WHATWG table), sorted by name.",
        "//! Written by tools/gen-html-entities.py: do not edit.",
        "",
        "/// The longest name that also stands without its `;`.",
        f"pub const LONGEST_SHORT: usize = {short};",
        "",
        "/// (name, with its `;` where it needs one; what it stands for)",
        "#[rustfmt::skip]",
        f"pub static ENTITIES: [(&str, &str); {len(table)}] = [",
    ]
    for k, v in table:
        esc = "".join(f"\\u{{{ord(c):x}}}" for c in v)
        out.append(f'    ("{k.decode()}", "{esc}"),')
    out.append("];")
    return "\n".join(out) + "\n"


def main():
    want = render()
    if sys.argv[1:] == ["--check"]:
        with open(OUT, encoding="ascii") as f:
            if f.read() != want:
                sys.exit("entities.rs is not what tools/gen-html-entities.py writes")
        return
    if sys.argv[1:]:
        sys.exit(__doc__)
    with open(OUT, "w", encoding="ascii") as f:
        f.write(want)


main()
