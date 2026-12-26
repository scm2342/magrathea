# The extractor of the check doc-diagrams (AGENTS.md, "User documentation"): it writes each Mermaid block of the
# Markdown files below <root> into <out>/NNN.mmd and a line "NNN <file>:<line>" into <out>/index.txt, so that a
# failure of the renderer names the file and the line of the block. An unclosed block is an error.
import os
import sys


def main(root, out):
    os.makedirs(out, exist_ok=True)
    n, errors, index = 0, [], []
    for d, dirs, files in os.walk(root):
        dirs.sort()
        for f in sorted(files):
            if not f.endswith(".md"):
                continue
            p = os.path.join(d, f)
            rel = os.path.relpath(p, root)
            block, start = None, 0
            with open(p, encoding="utf-8") as fh:
                for i, line in enumerate(fh, 1):
                    t = line.strip()
                    if block is None:
                        if t.startswith("```") and t[3:].strip() == "mermaid":
                            block, start = [], i
                        continue
                    if t.startswith("```"):
                        n += 1
                        name = "%03d" % n
                        with open(os.path.join(out, name + ".mmd"), "w", encoding="utf-8") as w:
                            w.write("".join(block))
                        index.append("%s %s:%d\n" % (name, rel, start))
                        block = None
                        continue
                    block.append(line)
            if block is not None:
                errors.append("%s:%d: the Mermaid block is not closed" % (rel, start))
    with open(os.path.join(out, "index.txt"), "w", encoding="utf-8") as w:
        w.write("".join(index))
    for e in errors:
        print(e, file=sys.stderr)
    print("%d Mermaid blocks" % n)
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
