# IDEA-0066: A size limit for the Nebula log of `magrathea up`

- Status: Promoted to release 0.56 (S-573, question 609)
- Date: 2026-12-26
- Related ADRs: ADR-0009 (the output of Nebula goes to journald or to a file, never through a pipe: this idea keeps
  the file), ADR-0023 (monitoring with Prometheus, logs and OpenTelemetry), ADR-0002 (security and resilience first)

## Idea

`magrathea up` keeps the full output of Nebula in `~/.local/state/magrathea/nebula.log`, and limits its size:

1. `up` examines the size of `nebula.log` at its check of Nebula (each 5 s). The next steps start above 5 MB.
2. `up` copies `nebula.log` to a temporary file and renames this file to `nebula.log.1`.
3. `up` immediately sets the size of `nebula.log` to zero. Nebula continues to write into the same file.
4. `up` compresses `nebula.log.1` with gzip into a temporary file and renames this file to `nebula.log.1.gz`. The new
   file replaces the old one. Then `up` removes `nebula.log.1`.

There is one old file. There is no setting. When Nebula does not start, `up` also prints the last lines of
`nebula.log`, not only the path of the file.

## Reason

`nebula.log` has no size limit: `up` only appends to it. Nebula logs packets of senders without authentication, so
other hosts can fill the disk of the user. S-98 (plan 30) corrected the same problem for the OpenRC service of Alpine.
The finding is S-573 (plan 30); this idea is its proposed fix.
The other log files (macOS, the BSDs, Windows) have a size limit.

## Notes

- **A copy, not a move.** Nebula has an open file, not a name. After a move, Nebula continues to write into the moved
  file. Nebula gets the file as its standard output and cannot open it again.
- **A small loss is accepted.** The lines that Nebula writes between the end of the copy (step 2) and step 3 are lost.
  The compression comes after step 3, so its duration does not make this time longer.
- **A failure of the compression.** `nebula.log.1` stays, and `up` tries again at a later check. `up` does not start a
  new copy while `nebula.log.1` is there.
- **The limit is approximate.** The file can become larger than 5 MB between two checks, and while the compression
  fails. Nebula continues after a crash of `up`; then there is no limit until the next `up`.
- **The checks must not wait.** The compression must not delay the supervision of Nebula and the agent.
- **The files of root in the directory of the user (F25, plan 30).** `up` is root, and the user controls the directory.
  Each operation must use `userDir` (no symbolic links, the owner is the user). The copy needs a maximum size, because
  the user can replace the file.
- **gzip, not zstd.** gzip is in the standard library of Go, and `zcat` is available on almost all hosts. zstd needs a
  direct dependency (`klauspost/compress`), and its advantage is small for one file of 5 MB.
- **No journald for `up`.** `up` is a command in the foreground: its log goes to the terminal. A user who wants the
  journal uses the installation with the systemd units. An option for journald is possible later, but it adds a second
  way to test and to document.
- **Alternative: Nebula writes and rotates the file itself.** Then a move is possible, and no line is lost. But
  `magrathea nebula` needs a new option, and the output of a crash (the standard error output) needs its own solution.
- **Possible addition:** `up` reads the new lines of `nebula.log` and shows the warnings and errors in the terminal. It
  must read the file, not a pipe (ADR-0009), and it must limit the number of the lines.
- Tests: the log during and after a rotation (Nebula continues to write), a failure of the compression, a symbolic link
  with the name of each file, and `magrathea down -purge` (the old file goes too).
