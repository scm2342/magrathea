# 53. The usability round (release 0.40.1)

Status: done (questions 426 to 433, the owner on 2026-12-10). Release 0.40.1; the follow-up of question 431 in 0.41.
This plan was written in release 0.46 from the material of the round (2026-12-10).

## 1. The goal

The frontends are easy to use and consistent (ADR-0002: ease of use is very close to security and resilience). One
round examined each frontend against one checklist with sources, before the soft release (plan 48).

## 2. The method

1. A checklist with sources (§3). Each rule gives a yes or no answer in a review.
2. One reviewer for each area: the tray, the TUI, the web GUI, the CLI, the Android app and the documentation. Each
   reviewer used the cross-cutting rules and the rules of its area, and gave each finding an ID (U01 to U83), a
   severity, the location, the problem, the rule and a fix.
3. A second agent verified each finding against the code (`CONFIRMED` or `PARTLY`, with the evidence). No finding
   was rejected.
4. The findings that change a behavior or a concept went to the owner as questions (426 to 433). The agent decided
   the others (AGENTS.md: small defaults).
5. One implementer for each area, in a separate worktree, with a failing test first. The agent merged the commits
   on `main`; the full check of 0.40.1 ran the VM tests of the frontends.

## 3. The checklist

The sources: the 10 usability heuristics of Nielsen and the NN/g guidelines (progressive disclosure, error
messages), the Command Line Interface Guidelines (clig.dev), the GNU and POSIX rules of the command line, the GNOME
HIG (menus, notifications), the KDE HIG (status changes), WCAG 2.2 AA, the Android core app quality guidelines,
Material Design 3, Diátaxis, ASD-STE100 (`plans/README.md`) and ADR-0002.

The cross-cutting rules (all frontends):

1. One glossary: one concept has one term in all frontends and in `doc/`.
2. The same action has the same verb everywhere. A button says the action, not "OK".
3. An error message tells what occurred, why, and the next step.
4. A form keeps the correct input after an error.
5. The default of each option is the secure one; the other option needs a choice and tells the risk.
6. The confirmation follows the risk class, with the same three levels in all frontends: no question for a low,
   reversible action; a confirmation that names the object and the effect for a moderate one; the name of the object
   typed for a severe one. Governance (four-eyes, step-up) replaces a dialog: do not ask two times.
7. Progressive disclosure: collapse only rare settings, settings for experts and settings with a safe default; at
   most two levels; a label that tells what is behind it.
8. Never collapse errors, warnings, a state that blocks the user, approvals that wait, a value that is not the
   default, and the consequences of a risky action.
9. The state of the system is always visible: the connection, the expiry of the certificate, the approvals that
   wait. After a change, show the new state.
10. Recognition, not recall: show the valid values and identifiers that the user can copy.
11. The same flow in each frontend: the guided onboarding has the same steps and names (one engine).
12. The texts are in ASD-STE100, also the labels, the errors and the help.
13. Never show a secret by default. Show it one time, with a copy action and a warning.

Each area also has its own rules (the web GUI, the TUI, the tray, the NetworkManager plugin, the CLI, the Android
app, the documentation). A later round starts from the same checklist; the rules of the web GUI are also in the
skill `gui-review`.

## 4. The findings

| Area | IDs | Findings | Verified as partly correct |
|------|-----|----------|----------------------------|
| Tray | U01 to U13 | 13 | U02 |
| TUI | U14 to U27 | 14 | U16, U24, U27 |
| Android | U28 to U42 | 15 | U28, U41 |
| Documentation | U43 to U56 | 14 | none |
| CLI | U57 to U73 | 17 | U60 |
| Web GUI | U74 to U83 | 10 | U82 |

83 findings: 75 confirmed, 8 partly correct, none rejected. The most frequent kinds: different terms and verbs in
the frontends, the state not first on "This device", sections that collapse a warning, release numbers and plan
references in the texts of the frontends, `-h` of a command without its usage, and error messages without the next
step.

## 5. The decisions

- Question 426: the page Advanced of the web GUI has a contents list and a list "Needs attention" at the top; each
  section collapses, and opens when it needs attention or a value is not the default.
- Question 427: the TUI and the web GUI show the connection first on "This device"; the title of the tray keeps the
  state and adds the number of the items that need attention.
- Question 428: the menu of the tray has a stable structure in groups; an item that is not possible is disabled;
  "Notifications…" is "Desktop settings…".
- Question 429: "Reconnect" is the verb for the closing of a tunnel in all frontends (the CLI command `tunnel close`
  stays).
- Question 430: the key `D` of the TUI asks before it starts the debug mode; the exit node moves from `x` to `e`, so
  that `x` is "reject" in each view.
- Question 431: the questions of the CLI accept `y` and `yes` and go to stderr. In 0.41: an admin change without a
  terminal and without `-yes` is refused; a change that became a proposal ends with the exit code 3.
- Question 432: no change: the notification of a debug session stays a choice on the page Desktop (U13 not done).
- Question 433: no change: the icons stay (U04 not done).

## 6. The result

All findings are done in 0.40.1, except U04 and U13 (questions 433 and 432) and the parts that the reports of the
implementers list as left out (the web GUI half of U24; U31 in a reduced form). The commits are on `main` before the
tag `v0.40.1`.

## 7. Related ideas

None.
