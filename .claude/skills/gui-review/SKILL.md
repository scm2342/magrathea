---
name: gui-review
description: Review the look and the usability of the Magrathea web GUI - build the gallery (headless Chromium shoots every page and the review page of each form kind, in several widths, with automatic layout checks), let parallel reviewers look at the screenshots, verify and merge their findings against the code, report them by severity, and (when the owner agrees) fix them in groups with a failing test first and a new gallery to compare. Use when the owner asks to look at the web GUI, to review the GUI, its layout, its texts or its usability, or to check a GUI change visually.
---

# GUI review

A GUI review has 6 steps. Keep the owner informed with short notes between the steps.

Files of this skill:

- `review-prompt.md` – the prompt for the reviewers (fill the placeholders `{{…}}`).

The tool (in the repository):

- `internal/gui/gallery_test.go` (build tag `gallery`): `TestGallery` serves the GUI with a fake backend and rich
  example data (long names, multi-line texts, every state, an offline root, a halted rollout). Add example data
  there when a page or a case has none: the gallery only shows what the fake returns.
- `nix/gallery/gallery.py`: Selenium with headless Chromium. It opens each page of `PAGES`, a variant with each
  `<details>` open, submits one form of each kind (dummy values) and shoots the result (mostly the review page).
  The automatic checks: a literal `\n`, a page wider than the screen, an element outside the screen, cut text,
  a narrow box with much text, a control without a name.
- `nix/gallery.nix`: `nix build .#gui-gallery` (light; widths 1440, 1024 and 390) and `.#gui-gallery-dark`. The
  devshell command `gui-gallery [dark]` writes the result to `.cache/gui-gallery[-dark]/`.

Chromium does not start in the sandbox of an agent session (nono). Do not weaken the sandbox: the Nix daemon runs
the gallery as a build (as the VM tests). Nix sees only the files that git tracks: `git add` new files first.

## Step 0: preparation

1. Read `AGENTS.md` and the templates and CSS of `internal/gui` (`templates/`, `static/gui.css`, `static/gui.js`).
2. Another session may work on `main`. For a review with fixes, work in a git worktree on a branch (for example
   `.cache/wt-gui-<topic>`), and commit only there; the owner merges it.
3. When the owner reports a problem that the gallery does not show (for example a text of MCP), add the case to
   the example data of `gallery_test.go` first.

## Step 1: the gallery

1. `nix build -L .#gui-gallery -o <workspace>/gal` (some minutes; run it in the background). For the dark
   theme also `.#gui-gallery-dark`.
2. Read `index.txt` (the screens) and `findings.txt` (the automatic checks). Group the automatic findings by
   cause; one CSS rule often makes many of them.

## Step 2: the review (parallel reviewers)

Start 3 or 4 reviewers with the Agent tool (`subagent_type: "general-purpose"`), in parallel, each with a part of
the screens (for example: the device and the account; the lists; Changes, Policy and the reviews; Advanced, the
topology and the phone width). Fill `review-prompt.md` for each one: the screen files, the matching templates,
and the automatic findings of its screens. The reviewers read the PNG files with the Read tool.

## Step 3: verify and merge

1. Merge the findings; one cause is one finding (with all its places).
2. Verify each finding against the code (the template, the CSS rule, the handler) and quote the place. Mark a
   finding that only the fake data makes ("fake?"), for example a date of 1970 from a zero time.
3. Rate it: **high** (wrong information, a failure that looks like a success, a function that can not be reached,
   a decision that the user can not read), **medium** (confusing, inconsistent, hard to use), **low** (polish).

## Step 4: the report

Give the owner the findings by severity: what, where (`file:line`, the screen), why it matters, and the fix. End
with the proposed groups of fixes and ask which to do. Do not fix before the owner agrees.

## Step 5: the fixes

For each group (in the order that the owner agreed):

1. A failing unit test first (`internal/gui/*_test.go`, with the fake backend): the HTML that the fix must give
   (a class, a text, a parameter). A pure CSS or JavaScript fix has no Go test: the gallery is its test; say so
   in the commit message.
2. The fix; the user documentation of the GUI (`doc/frontends.md` and others) in the same commit when it changes
   a statement.
3. `go test ./internal/gui` and `golangci-lint run ./internal/gui` (in the sandbox: set
   `GOLANGCI_LINT_CACHE=$PWD/.cache/golangci-lint`).
4. One commit for each group: `fix(gui): …`, the finding numbers in the body, `Tested: …`.

## Step 6: compare

Build the gallery again and compare it with the gallery of step 1: the automatic findings (their number and
kinds) and the screens of each fixed finding. Report what changed, what is still open, and new problems. Then
`check` before the owner merges (AGENTS.md).
