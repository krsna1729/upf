#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""The parity matrix, ci/parity.json: which test proves what on which target.

  ci/parity.py            check it, and that docs/parity.md is its rendering
  ci/parity.py --render   write docs/parity.md

A cell fails the check if its lane, Go test or NIC layout does not exist, if no
CI run executes the lane, or if the lane's loops, or the workflow's over the
N4_LANES, do not include the target. It reads scripts, not results: a test that
skips itself passes here. A target without a test needs a reason: `gap` is work
left, `missing` is a decision.
"""

import json
import os
import re
import subprocess
import sys

os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..'))
DOC = 'docs/parity.md'
TITLES = {'graph': 'Graph UPF', 'appliance': 'Appliance', 'session-major': 'Session-major'}


def code(path):
    """A script without its comment lines."""
    with open(path) as f:
        return '\n'.join(line for line in f if not line.lstrip().startswith('#'))


def runs_on(text, targets):
    """The targets a script's loops and calls name; its `case` arms do not count."""
    named = re.findall(r'^\s*for \w+ in ([^;\n]+);', text, re.M)
    named += re.findall(r'\bUPF_TARGET=([\w-]+)', text)
    named += re.findall(r'\bgraphs="([^"]+)"', text)
    words = set(' '.join(named).replace('"', ' ').split())
    if 'upf' in words:  # deploy/upf.yaml
        words.add('graph')
    return words & set(targets) or {'graph'}


def layouts(lane, target):
    if lane == 'ci/all-modes.sh':
        with open('ci/all-modes.py') as f:
            text = f.read()
        found = set(re.findall(r"^    '([\w-]+)': \[\[", text, re.M))
        # The graph UPF runs only on the NICs deploy/upf.yaml has.
        return found & set(re.findall(r"^SHIPPED = '([\w-]+)'", text, re.M)) if target == 'graph' else found
    found = re.search(r'\|\| set -- (.+)', code(lane))
    return set(found.group(1).split()) if found else set()


def main():
    with open('ci/parity.json') as f:
        matrix = json.load(f)
    targets = matrix['targets']
    with open('.github/workflows/ci.yml') as f:
        workflow = f.read()

    def lanes(name):
        block = re.search(rf'^  {name}: >-\n((?:    .*\n)+)', workflow, re.M)
        return set(block.group(1).split())
    gating, core, n4 = lanes('GATING_LANES'), lanes('CORE_LANES'), lanes('N4_LANES')
    (each,) = re.findall(r'for target in ([\w -]+); do\n\s*for lane in \$N4_LANES', workflow)
    tests = set(re.findall(r'^[^:]+:func (Test\w+)\(', subprocess.run(
        ['git', 'grep', '--untracked', '-E', '^func Test', '--', '*_test.go'],
        check=True, capture_output=True, text=True).stdout, re.M))
    errors = []

    def when(lane):
        if lane in n4 or lane in gating:
            return 'pull request'
        # The weekly run executes every lane ci/verify.sh finds in docs/claims.json.
        return 'nightly' if lane in core else 'weekly' if lane in claims else None
    with open('docs/claims.json') as f:
        claims = set(re.findall(r'ci/[\w.-]+\.sh', f.read()))

    def check(row, target, evidence):
        lane, _, test = evidence.partition(' ')
        layout, test = (test, '') if test and not test.startswith('Test') else ('', test)
        where = f'{row} / {target}: {evidence}'
        if not os.path.isfile(lane):
            errors.append(f'{where}: no such lane')
            return None
        if not when(lane):
            errors.append(f'{where}: no CI run executes it')
        text = code(lane)
        # ci/session-path.sh's arms and the lanes that wrap it run its tests.
        inner = text + (code('ci/session-path.sh') if 'ci/session-path.sh' in text else '')
        if layout and layout not in layouts(lane, target):
            errors.append(f'{where}: the lane has no such layout for this target')
        if target not in (each.split() if lane in n4 else runs_on(text, targets)):
            errors.append(f'{where}: the lane does not run {target}')
        if test and test not in tests:
            errors.append(f'{where}: no such test')
        elif test and test not in inner:
            errors.append(f'{where}: the lane does not run that test')
        return lane, test, when(lane)

    out = ['# Target parity', '',
           'Rendered by `ci/parity.py --render` from `ci/parity.json`; CI checks it. Each cell names',
           'the test that proves the behavior on that target and the most frequent CI run that',
           'executes it. All of it runs on virtual links; no row is a result on a physical NIC.', '']
    for group in matrix['groups']:
        out += [f"## {group['name']}", '', '| | ' + ' | '.join(TITLES[t] for t in targets) + ' |',
                '|---|' + '---|' * len(targets)]
        notes = []
        for row in group['rows']:
            unknown = set(row) - {'row', 'all', 'gap', 'missing', *targets}
            if unknown or ('all' in row and set(row) & set(targets)) or ('gap' in row and 'missing' in row):
                errors.append(f"{row['row']}: bad keys {sorted(row)}")
            cells, empty = [], False
            for t in targets:
                evidence = row.get('all', row.get(t, []))
                found = [c for c in (check(row['row'], t, e) for e in evidence) if c]
                empty |= not evidence
                cells.append('<br>'.join(dict.fromkeys(f'`{lane}` ({run})' for lane, _, run in found)) or
                             ('**gap**' if 'gap' in row else 'not tested'))
            reason = row.get('gap') or row.get('missing')
            if empty and not reason:
                errors.append(f"{row['row']}: a target has no test and no reason is given")
            if reason and not empty:
                errors.append(f"{row['row']}: every target has a test; drop the reason")
            if reason:
                notes.append(f"- {row['row']}: {reason}")
            out.append(f"| {row['row']} | " + ' | '.join(cells) + ' |')
        out += [''] + (notes + [''] if notes else [])
    text = '\n'.join(out).rstrip() + '\n'
    if errors:
        sys.exit('\n'.join(errors))
    if '--render' in sys.argv[1:]:
        with open(DOC, 'w') as f:
            f.write(text)
        return
    with open(DOC) as f:
        if f.read() != text:
            sys.exit(f'{DOC} is stale: run ci/parity.py --render')
    print(f"parity: {sum(len(g['rows']) for g in matrix['groups'])} rows, every test named exists and is called on its target")


main()
