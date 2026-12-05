# The Go vulnerability database for the check govulncheck (plan 30): a pinned copy, so that the check is
# reproducible. Update it with the devshell command update-vulndb (it writes the new hash and the date here).
# E-03 (SR-2026-12-02b): the date of the database (`modified` of index/db.json); `release sign` refuses a tag when
# it is more than 30 days older than the tagged commit. The upstream file can change without a new date: then the
# hash does not match, and update-vulndb makes a new pin.
# modified: 2026-12-04T21:12:45Z
{ fetchurl }:
fetchurl {
  url = "https://vuln.go.dev/vulndb.zip";
  hash = "sha256-RkmkVuedV5o/P4NMPqeGXHEJ5Xr1kH4GtqfZvfZlYSs=";
}
