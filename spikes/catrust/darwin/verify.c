// The spike ca-trust on macOS (plan 60 step a): the trust engine of Security.framework (Safari, the apps of the
// system) checks one leaf with one root as the only anchor.
//   verify <root.der> <leaf.der> ssl <host>   the policy of a TLS server with the host name
//   verify <root.der> <leaf.der> codesign     the policy of code signing
// Exit 0: trusted. Exit 1: not trusted (the reason on stderr). Exit 2: usage or a bad file.
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>
#include <stdio.h>
#include <string.h>

static SecCertificateRef load(const char *path) {
  FILE *f = fopen(path, "rb");
  if (!f) return NULL;
  static unsigned char buf[65536];
  size_t n = fread(buf, 1, sizeof buf, f);
  fclose(f);
  CFDataRef d = CFDataCreate(NULL, buf, (CFIndex)n);
  SecCertificateRef c = SecCertificateCreateWithData(NULL, d);
  CFRelease(d);
  return c;
}

int main(int argc, char **argv) {
  if (argc < 4) {
    fprintf(stderr, "usage: verify <root.der> <leaf.der> ssl <host> | codesign\n");
    return 2;
  }
  SecCertificateRef root = load(argv[1]), leaf = load(argv[2]);
  if (!root || !leaf) {
    fprintf(stderr, "verify: cannot read a certificate\n");
    return 2;
  }
  SecPolicyRef pol;
  if (strcmp(argv[3], "ssl") == 0 && argc == 5) {
    CFStringRef host = CFStringCreateWithCString(NULL, argv[4], kCFStringEncodingUTF8);
    pol = SecPolicyCreateSSL(true, host);
  } else if (strcmp(argv[3], "codesign") == 0) {
    pol = SecPolicyCreateWithProperties(kSecPolicyAppleCodeSigning, NULL);
  } else {
    fprintf(stderr, "verify: unknown policy\n");
    return 2;
  }
  if (!pol) {
    fprintf(stderr, "verify: no policy\n");
    return 2;
  }
  const void *leaves[] = {leaf};
  CFArrayRef certs = CFArrayCreate(NULL, leaves, 1, &kCFTypeArrayCallBacks);
  const void *anchors[] = {root};
  CFArrayRef anc = CFArrayCreate(NULL, anchors, 1, &kCFTypeArrayCallBacks);
  SecTrustRef trust;
  if (SecTrustCreateWithCertificates(certs, pol, &trust) != errSecSuccess) {
    fprintf(stderr, "verify: SecTrustCreateWithCertificates failed\n");
    return 2;
  }
  SecTrustSetAnchorCertificates(trust, anc);
  SecTrustSetAnchorCertificatesOnly(trust, true);
  SecTrustSetNetworkFetchAllowed(trust, false);
  CFErrorRef err = NULL;
  if (SecTrustEvaluateWithError(trust, &err)) {
    printf("trusted\n");
    return 0;
  }
  CFStringRef desc = err ? CFErrorCopyDescription(err) : NULL;
  char msg[512] = "no reason";
  if (desc) CFStringGetCString(desc, msg, sizeof msg, kCFStringEncodingUTF8);
  fprintf(stderr, "%s\n", msg);
  return 1;
}
