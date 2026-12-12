#!/usr/bin/env python3
"""Overlay a honeyfs-generated tree on Cowrie's bundled filesystem.

Usage: honeyfs-merge.py GENERATED.pickle OUT.pickle

GENERATED.pickle is made with Cowrie's createfs from the honeyfs output
directory. Its entries are added to a copy of Cowrie's bundled fs.pickle:
new names are added, directories present in both are merged, and where a
name already exists with a different type the bundled entry is kept (so
/etc/passwd and the other files Cowrie needs stay in place). New entries
are owned by root. File contents come from [honeypot] contents_path.
"""
import pickle
import sys

from cowrie.core.resources import open_data_binary

A_NAME, A_TYPE, A_UID, A_GID, A_CONTENTS = 0, 1, 2, 3, 7
T_DIR = 1


def chown_root(entry):
    entry[A_UID] = 0
    entry[A_GID] = 0
    if entry[A_TYPE] == T_DIR:
        for child in entry[A_CONTENTS]:
            chown_root(child)


def merge(dst, src, stats):
    names = {c[A_NAME]: c for c in dst[A_CONTENTS]}
    for child in src[A_CONTENTS]:
        have = names.get(child[A_NAME])
        if have is None:
            chown_root(child)
            dst[A_CONTENTS].append(child)
            stats["added"] += 1
        elif have[A_TYPE] == T_DIR and child[A_TYPE] == T_DIR:
            merge(have, child, stats)
        else:
            stats["kept"] += 1


def main():
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    with open_data_binary("fs.pickle") as f:
        base = pickle.load(f)
    with open(sys.argv[1], "rb") as f:
        gen = pickle.load(f)
    stats = {"added": 0, "kept": 0}
    merge(base, gen, stats)
    with open(sys.argv[2], "wb") as f:
        pickle.dump(base, f)
    print("honeyfs-merge: %d entries added, %d bundled entries kept" % (stats["added"], stats["kept"]))


if __name__ == "__main__":
    main()
