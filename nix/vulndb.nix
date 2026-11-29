# The Go vulnerability database for the check govulncheck (plan 30): a pinned copy, so that the check is
# reproducible. Update it with the devshell command update-vulndb (it writes the new hash here).
{ fetchurl }:
fetchurl {
  url = "https://vuln.go.dev/vulndb.zip";
  hash = "sha256-IXZHq9SM8y2N8wj+X6WM+sQqrQUZDA3DbuP3Y5ug5N8=";
}
