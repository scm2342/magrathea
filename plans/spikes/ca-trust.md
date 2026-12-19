# Spike: ca-trust

- Date: 2026-12-19
- Nebula version: not used
- Test: `nix/tests/spike-ca-trust.nix` (Linux, VM test), `nix/tests/spike-ca-trust-darwin.nix` (macOS, a build on
  the Mac), `nix/windows/catrust.nix` (Windows, `windowsTests.runs.catrust`), `spikeCaTrustAndroid` in
  `nix/android.nix` (the Android emulator). None of them is in `check`. The code is in `spikes/catrust`.

## Question

Which platforms enforce the limits of a root CA of plan 60 §3.3 (the names of the zone, the addresses of the
overlay, the use `serverAuth` only) when a user trusts the root (plan 60 §5.1, question 510)?

## Method

`spikes/catrust gen` makes a root (ECDSA P-256) with critical name constraints (DNS `acme.internal`, IP
`10.87.0.0/16`) and the extended key usage `serverAuth`. It makes one leaf for each case:

| Case | Host of the URL | Leaf | Wanted |
|------|-----------------|------|--------|
| ok | `web.acme.internal` | DNS name in the zone (the control) | accept |
| ok-ip | an address in the overlay | IP address in the overlay, no common name (the control) | accept |
| ip-cn-text | an address in the overlay | IP address in the overlay, the common name "Acme web server" | accept |
| dns-out | `evil.example.com` | DNS name outside the zone | refuse |
| dns-mixed | `evil.example.com` | one name in the zone and one name outside it | refuse |
| ip-out | an address outside the overlay | IP address outside the overlay | refuse |
| cn-only | `evil.example.com` | the name outside the zone only in the common name | refuse |
| eku-client | `web.acme.internal` | name in the zone, extended key usage `clientAuth` | refuse |
| codesign | (no TLS) | extended key usage `codeSigning` | refuse |

`spikes/catrust serve` serves each leaf on its own port. On each platform the root goes into the trust store, and
the clients of the platform connect to each case:

- Linux (NixOS VM): OpenSSL 3.5.9 (`s_client`, curl 8.23.0), GnuTLS 3.8.14 (`gnutls-cli`), Firefox 162.0 (NSS 3.125.1,
  the root in the profile), Chromium 159 (the root in the NSS database of the user), Go `crypto/x509`.
- Windows 11 (the test image of plan 52): the root in `Cert:\LocalMachine\Root`; Schannel (`Invoke-WebRequest`),
  `curl.exe` (Schannel), Edge headless, and `X509Chain` for the chain alone (also with the policy code signing). An
  added address on the DHCP adapter of the VM turns DHCP off and stops SSH: the IP cases use the address of the
  adapter (the range of the root is then `/32`, a second and a third root have a `/24` and `10.87.0.0/16`), and
  `127.0.0.1` for the case outside. A fourth root without limits shows whether Windows matches an IP address at all.
- macOS 27.2.1 (the Mac of the owner, through its remote builder): `SecTrustEvaluateWithError` of Security.framework
  (the engine of Safari) with the root as the only anchor, the policy SSL with the host name, and the policy code
  signing (`spikes/catrust/darwin/verify.c`; the builder does not permit `/usr/bin/security`).
- Android 13 (API 33, the emulator image `default`): the root in the CA store of the user
  (`/data/misc/user/0/cacerts-added`, as the settings put it), `X509TrustManagerExtensions.checkServerTrusted` with
  the host (`spikes/catrust/android/CaTrust.java` in `app_process`). This call does not check the host name; an app
  does that after it.

## Result

| Case | Linux: OpenSSL, curl, NSS, Firefox, Chromium, Go | Linux: GnuTLS | Windows: Schannel, curl.exe, Edge | macOS | Android |
|------|------|------|------|------|------|
| ok | accept | accept | accept | accept | accept |
| ok-ip | accept | accept | **refuse** (note 1) | accept | accept |
| ip-cn-text | accept | **refuse** (note 2) | refuse (notes 1, 2) | accept | accept |
| dns-out | refuse | refuse | refuse | refuse | **accept** |
| dns-mixed | refuse | refuse | refuse | refuse | **accept** |
| ip-out | refuse | refuse | refuse | refuse | **accept** |
| cn-only | refuse | refuse | refuse | refuse | (no host check) |
| eku-client | refuse | refuse | refuse | refuse | refuse |
| codesign | (not tested) | (not tested) | refuse (`NotValidForUsage`) | **accept** (note 3) | (not tested) |

1. Windows: the chain alone (`X509Chain`) accepts ok-ip with each of the three ranges. Schannel refuses the
   connection with `SEC_E_WRONG_PRINCIPAL`, also under the root without limits. Thus Windows does not match a host
   of an IP address with the IP address of the leaf. This is not an effect of the limits.
2. GnuTLS and the chain of Windows (`HasNotPermittedNameConstraint`) check a common name of free text against the DNS
   constraints. A leaf without a common name, or with a name in the zone, passes.
3. macOS: with the root as a direct anchor, the policy code signing accepts the leaf. The extended key usage of the
   root limits only TLS. A root in the keychain with the trust setting "SSL" only (`security add-trusted-cert -p
   ssl`) is not tested in the build: the build has no keychain (the check by hand below).

Android: the trust manager of the platform does not apply the name constraints of a root in the store of the user.
It applies the extended key usage. The result agrees with the first facts of plan 60 §5.1 (the code of Chrome for
the trust store of Android).

The check by hand on the Mac (not done; the owner, 2026-12-19: a release has no tests by hand except in an
exceptional case; the documentation marks the parts as not tested): the root in the login keychain with "Secure Sockets Layer (SSL): Always Trust"
and the other uses at "no value specified"; Safari, Chrome and Firefox open `ok` and refuse `dns-out` and
`ip-out`; `security verify-cert -p codeSign` refuses the leaf codesign.

## Decision

- **Linux, Windows and macOS enforce the limits.** The table of plan 60 §5.1 in the binary permits "save" on them.
- **Android does not enforce the name constraints.** Android gets no "save"; the frontend shows the text of plan 60
  §5.1. The test with a real phone is not necessary.
- OpenBSD and FreeBSD are not tested: no "save" until a test (a small default; the same clients as on Linux, but
  LibreSSL on OpenBSD).
- The model text for macOS (plan 60 §5): the trust setting "SSL" only, not "Always Trust" for all uses.
- The recipe of plan 59 §6.2 and the model texts: a leaf has no common name, or a common name in the zone.
- On Windows, a web site of the overlay has a DNS name. A certificate for an IP address does not operate there
  (Schannel), with any CA.

## Effect on ADRs and ideas

- ADR-0092 (plan 60): no change of the decision. The matrix of §5.1 has the result; the platform table of the binary
  is: Linux, Windows and macOS yes; Android, OpenBSD and FreeBSD no.
- ADR-0091 (plan 59): no change. The recipe (§6.2) gets the rule of the common name.
- No idea changes.
