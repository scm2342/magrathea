# Report formats of a security round

## §A – The report of a reviewer (`review-<area>.md`)

```markdown
# Review <round ID>, area <area ID>: <area name>

Reviewer: <model>. Baseline: <commit>. HEAD: <commit>. Date: <date>.

## Summary
<5 lines at most: the state of the area, the most important findings>

## Findings

### <area ID>-01: <title>
- Severity: <critical|high|medium|low|info> – rule: <the row of classification.md §3 that matches, in a few words>
- Confidence: <confirmed|plausible|speculative>
- Attacker: <A1…A10>   Property: <P-…>
- Location: <file:line>, <file:line>
- Description: <what is wrong>
- Scenario: <the attacker, the input, the steps, the wrong result>
- Evidence:
  ```go
  <the relevant code, quoted>
  ```
- Recommendation: <the fix>
- Test: <a test that fails today>
- Related: <plan, ADR, earlier S-<n>, documentation page>

## Checked and found correct
<the controls and documentation statements that you checked and that are correct, one line each: this shows the
coverage>

## Maturity (area E only, or remarks of the other areas)
| Dimension | Level 0-4 | Evidence | Change since the last round |
```

## §B – The verified round report (`report.md`, the agent)

```markdown
# Security round <round ID>

Baseline <commit>, HEAD <commit>, reviewers <models and areas>, verified by <model>.

## Verdict
<classification.md §5.2 value>, last round: <value>. <3 lines of reason>

## Maturity
| Dimension | Level | Last round | Evidence |

## Findings
| S-ID | Temp ID | Severity (reviewer → verified) | Confidence | Attacker | Property | Title | Release |

### S-<n>: <title>
<the fields of §A, with the verification: verdict, the code that the agent checked, the rule of the final level>

## Rejected
| Temp ID | Title | Reason (code reference, or the accepted risk) |
```

## §C – The summary for the owner (the final message)

1. **Verdict and maturity**: the verdict, the table of the dimensions with the change.
2. **Found**: counts by severity (confirmed / plausible / rejected); one line for each confirmed or plausible finding.
3. **Fixed**: for each release, the findings with their commits; the documentation fixes.
4. **Deferred**: the findings in the backlog or a later release, with the reason.
5. **Rejected**: one line each with the reason.
6. **Release commands**, for each release in order, for example:

```sh
# release-0.29 (patch 0.29.1): S-31, S-32
cd .cache/wt-0.29 && nix develop -c check          # passed: <date>
git tag -s v0.29.1 -m "Magrathea 0.29.1"
release sign <minisign secret key> <APK keystore> <GPG home> v0.29.1
git push origin release-0.29 v0.29.1
# main (minor 0.30): S-33 … ; then VERSION 0.31.0 on main, and the rotation of the upgrade test (release/README.md, step 4)
```

Add `fuzz-long` and `vm-test chaos` before the tag when classification.md §6 requires them.
