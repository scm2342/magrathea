# 76 – Rules for the user documentation

Status: **draft** (2026-12-31).

This plan gives the rules for the pages in `doc/` and for `README.md`. AGENTS.md (User documentation) has the
process rules: one topic on one page, no history, the docs in the same commit as the feature, the diagrams. This
plan adds the rules for the content and the structure. The main aim is a low load on the reader: the reader gets the
information for the current task, and not more.

Each rule has an ID (`L1`, `S2`, …). A review quotes the ID.

## Sources

The rules come from these sources, adapted to Magrathea:

| Source | What we took |
|--------|--------------|
| ASD-STE100 (ADR-0003) | Short sentences, one topic in each sentence, active voice, imperative, a controlled vocabulary. |
| Diátaxis (diataxis.fr) | Four kinds of pages: tutorial, how-to, reference, explanation. Do not mix them in one section. |
| Minimalism (J. M. Carroll; H. van der Meij) | Start with the task of the reader. Help the reader to find and recover from errors. Cut text that does not help to do the task. |
| Write the Docs, documentation principles | Skimmable, exemplary, consistent, current ("incorrect docs are worse than missing docs"), cumulative, complete, addressable, discoverable. |
| Google developer documentation style guide | The condition before the instruction, numbered steps, meaningful link text, code in monospace, "you" for the reader, no future plans. |
| Information Mapping; cognitive load research (Sweller; Miller) | Small chunks with a label, one idea in each chunk, a small number of items in a list or in a step. |
| GOV.UK content design; plain language | Put the most important information first. Write for the task of the reader, not for the structure of the system. |

## L – the load on the reader

- **L1 – The task first.** Each section starts with what the reader can do or must know, in one or two sentences.
  The background comes after the task, or on the concepts page.
- **L2 – The common path first.** Give the default way first, completely. Put the options, the other platforms and
  the special cases after it, under a separate heading or in a short list. Do not interrupt a procedure with them.
- **L3 – Small chunks.** A paragraph has a maximum of 5 sentences and one topic. A list has a maximum of
  approximately 7 items; with more items, make groups with a label.
- **L4 – Not all flags.** A how-to section shows only the flags that the task needs. The full list of flags belongs
  to `-h` of the command or to a reference section. Give a flag in the text only with its effect for the reader.
- **L5 – No internal details without a reason.** An internal detail (a data structure, a key format, the name of an
  internal process) is in a user page only when the reader needs it for a decision, a security judgment or a
  diagnosis. Else remove it, or move it to the concepts page.
- **L6 – One new term at a time.** Define each term at its first use on the page, or link to its definition in
  `concepts.md`. A section introduces a maximum of approximately 3 new terms.
- **L7 – No nested exceptions.** Do not put an exception into a parenthesis inside another exception. Write a
  separate sentence or a list item for each case.
- **L8 – The reader's role.** A page for users (`doc/user/`) does not require knowledge of the admin guide. A page
  for users does not show admin commands, except as "ask your admin to …".

## S – the structure

- **S1 – One kind of text in each section** (Diátaxis). A section is a tutorial, a how-to, a reference or an
  explanation. A how-to section does not explain the design in long paragraphs; it links to the explanation.
- **S2 – Procedures are numbered steps.** A procedure with 3 or more actions is a numbered list. Each step has one
  action. A step has a maximum of approximately 2 sentences, plus a command block.
- **S3 – Prerequisites first.** A procedure starts with what the reader must have (a role, an invitation, a
  package, a session), before step 1.
- **S4 – The result.** A procedure ends with what the reader sees when it worked, and how to check it (a command and
  its expected output, or the status in a frontend).
- **S5 – Errors near the step.** When a step can fail in a known way, give the message and the next action near the
  step, or link to the section of `user/problems.md` or `admin/runbooks.md`.
- **S6 – Headings tell the content.** A heading names the task ("Revoke a device") or the subject ("Join tokens").
  A heading is not a full sentence and not a question. The reader can skim the headings of a page and find the task.
- **S7 – Cumulative order.** A page explains each idea before it uses it, or links to it. The tutorial uses only
  what it explained before.
- **S8 – Addressable.** Each task has its own heading, so that other pages, error messages and `magrathea docs
  search` can point to it.
- **S9 – Page size.** A page with more than approximately 600 lines, or with more than one audience, is a candidate
  for a split. The index pages (`README.md` of each part) list each page with one line.

## W – the words (in addition to ASD-STE100)

- **W1 – ASD-STE100.** All rules of `plans/README.md` (Writing rules) apply: a maximum of 20 words in a procedural
  sentence and 25 words in a descriptive sentence, one topic in each sentence, active voice, the imperative in
  instructions.
- **W2 – The condition first.** "To revoke a device, run …", "When the quorum is lost, …". Not: "Run … if you want to
  revoke".
- **W3 – Address the reader as "you".** Do not use "we". Name the role when it is not the reader ("your admin").
- **W4 – One term for one thing.** Use the terms of `concepts.md` and of the frontends. Do not use synonyms for
  variety ("server node", not alternately "server", "node" and "controller").
- **W5 – Meaningful link text.** The link text names the target ("[Join tokens](…)"), not "here" or "this page".
- **W6 – Code is code.** Commands, flags, file names, values and messages are in backticks. The names of buttons
  and fields of a frontend are in bold, with the exact text of the frontend.
- **W7 – No future and no history.** No "soon", "later", "planned", "from release X", "new in" (AGENTS.md).
- **W8 – Exact messages.** A message that the reader sees is quoted exactly as the code writes it.

## E – examples and correctness

- **E1 – An example for each task.** Each how-to section has at least one complete command or input that the reader
  can copy. Use the example names of the docs (`alice`, `example.org`, `laptop`) consistently.
- **E2 – Copyable commands.** A command block has only commands (and comments). The output is in a separate block,
  or after "The output is:". Do not mix prompts (`$`) into blocks that the reader copies.
- **E3 – Correct.** Each command, flag, default, output and link agrees with the code of the same commit (AGENTS.md).
- **E4 – Security statements are explicit.** A statement about what is protected, what is a secret, or who can see
  data is in the text, in bold or in its own sentence. It is not only in a diagram or a footnote.

## G – graphics

- **G1 – Mermaid only.** Each graphic is a Mermaid block in the Markdown (GitHub, `magrathea docs` and MCP show
  it). No images, no ASCII art for a flow. The format rules and the checks are in AGENTS.md (Diagrams).
- **G2 – A graphic instead of text, not in addition.** When a flow has 3 or more steps between parts, or an object has
  states, a diagram replaces the long paragraph. The text keeps the limits, the defaults, the exceptions and the
  security statements (E4).
- **G3 – Small graphics.** A maximum of approximately 7 parts in a diagram, and labels of a maximum of approximately
  6 words. Use the terms of W4 in the labels.

## C – completeness (the questions of a reader)

A page is complete when it answers these questions for its features:

- **C1 – What is it, and do I need it?** One or two sentences, and the alternative when the reader does not need it.
- **C2 – How do I do it?** The procedure of the common path (S2 to S4), for each frontend that the reader can use, or
  a link to the frontend page.
- **C3 – How do I see the state?** How to check the result or the current state.
- **C4 – How do I undo it or stop it?** The reverse action (remove, revoke, stop, rollback), and what it does not
  undo.
- **C5 – What can go wrong?** The known messages and their next action (S5), and the limits.
- **C6 – What are the defaults and the limits?** Defaults, maximum values, time limits, the required role.
- **C7 – What are the security effects?** E4.

Each user-visible function has its page or section: each command of `magrathea` and `magrathea admin`, each page of
the web GUI, each alert, each error message that tells the reader to do something.

## How to apply the rules

- A new or changed page obeys the rules in the same commit.
- A documentation review checks the pages against the IDs of this plan. A finding names the page, the line, the ID
  and a proposal. When a fix makes a text shorter and easier, prefer it to a fix that adds text.
- A rule that a program can check has a test in `internal/userdocs`:
  - `TestStyleRules`: a sentence of more than 45 words (W1; the limit catches only the worst sentences), "we" and
    "our" outside a quoted model text (W3), the link texts "here" and "this page" (W5), history words (W7; "the update
    from release …" is permitted), a prompt `$` in a command block (E2), a page of more than 700 lines (S9), and a
    prose line of more than 120 characters.
  - `TestAnchorsResolve`: each link to a section (`page.md#section`) in `doc/` and in the Go code goes to a heading.
  - `TestMermaidRules` and the check `doc-diagrams`: the format of the diagrams (G1).
- The other rules need a review by a person or an agent.
