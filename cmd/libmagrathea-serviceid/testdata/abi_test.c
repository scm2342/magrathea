// The C test of libmagrathea-serviceid (plan 66 §9, step g), built with AddressSanitizer and UBSan: the cases of
// magrathea-serviceid testheader, each header cut at each length, NULL and the length 0, 16 threads, the replay
// cache, accept on a TCP connection, check_peer, and the fork case.
//
// Usage: abi_test <directory of testheader> <file with the cases: "<file> <reason or -> <remote>" in each line>
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "magrathea_serviceid.h"

#define NETWORK "993c139721d439ffbd35006173914b25aa295b0a7199efb47b4261f43b0a3a37"
#define SERVICE "web.shop.test"
#define MAX_CASES 64

static int failures;

#define CHECK(cond, ...)                                                                                              \
	do {                                                                                                          \
		if (!(cond)) {                                                                                        \
			fprintf(stderr, "FAIL %s:%d: ", __FILE__, __LINE__);                                          \
			fprintf(stderr, __VA_ARGS__);                                                                 \
			fprintf(stderr, "\n");                                                                        \
			__atomic_add_fetch(&failures, 1, __ATOMIC_SEQ_CST);                                           \
		}                                                                                                     \
	} while (0)

struct tcase {
	char file[256];
	char reason[64]; // "-" for a valid header
	char remote[64];
	uint8_t *header;
	size_t len;
};

static struct tcase cases[MAX_CASES];
static int ncases;
static uint8_t *chain;
static size_t chainLen;

static uint8_t *readFile(const char *dir, const char *name, size_t *len) {
	char path[1024];
	snprintf(path, sizeof path, "%s/%s", dir, name);
	FILE *f = fopen(path, "rb");
	if (f == NULL) {
		perror(path);
		exit(2);
	}
	fseek(f, 0, SEEK_END);
	long n = ftell(f);
	fseek(f, 0, SEEK_SET);
	uint8_t *b = malloc(n > 0 ? (size_t)n : 1);
	if (fread(b, 1, (size_t)n, f) != (size_t)n) {
		perror(path);
		exit(2);
	}
	fclose(f);
	*len = (size_t)n;
	return b;
}

// newPolicy returns a complete policy of the test network (the mode TCP).
static magrathea_serviceid_policy *newPolicy(const char *prefix) {
	magrathea_serviceid_policy *p = magrathea_serviceid_policy_new();
	CHECK(p != NULL, "policy_new");
	CHECK(magrathea_serviceid_policy_set_network(p, NETWORK) == 0, "set_network");
	CHECK(magrathea_serviceid_policy_set_service(p, SERVICE) == 0, "set_service");
	CHECK(magrathea_serviceid_policy_set_test_anchor(p, 1) == 0, "set_test_anchor");
	CHECK(magrathea_serviceid_policy_set_chain(p, chain, chainLen) == 0, "set_chain");
	if (prefix != NULL) CHECK(magrathea_serviceid_policy_add_prefix(p, prefix) == 0, "add_prefix");
	int rc = magrathea_serviceid_policy_check(p);
	CHECK(rc == 0, "policy_check: %d %s", rc, magrathea_serviceid_strerror(rc));
	return p;
}

// expected returns the status code of a case.
static int expected(const struct tcase *c) {
	if (strcmp(c->reason, "-") == 0) return MAGRATHEA_SERVICEID_OK;
	for (int code = -40; code < 0; code++) {
		const char *r = magrathea_serviceid_reason(code);
		if (r != NULL && strcmp(r, c->reason) == 0) return code;
	}
	fprintf(stderr, "no status code of the reason %s\n", c->reason);
	exit(2);
}

// readCase reads the first n bytes of a case from a buffer of exactly n bytes (AddressSanitizer sees each read
// after its end).
static int readCase(const magrathea_serviceid_policy *p, const struct tcase *c, size_t n, size_t *consumed,
                    size_t *need, magrathea_serviceid_identity **out) {
	uint8_t *b = n > 0 ? malloc(n) : NULL;
	if (n > 0) memcpy(b, c->header, n);
	int rc = magrathea_serviceid_read(b, n, p, consumed, need, out);
	free(b);
	return rc;
}

static void checkIdentity(const magrathea_serviceid_identity *id, const char *name) {
	CHECK(magrathea_serviceid_identity_version(id) == 1, "%s: the version", name);
	CHECK(magrathea_serviceid_identity_attributable(id) == 1, "%s: attributable", name);
	const char *json = magrathea_serviceid_identity_json(id);
	CHECK(json != NULL && strncmp(json, "{\"v\":1,", 7) == 0 && strstr(json, "\"login\":") != NULL, "%s: the JSON %s",
	      name, json ? json : "(null)");
	CHECK(strcmp(magrathea_serviceid_identity_network(id), NETWORK) == 0, "%s: the network", name);
	CHECK(strcmp(magrathea_serviceid_identity_service(id), SERVICE) == 0, "%s: the service", name);
	CHECK(strcmp(magrathea_serviceid_identity_kind(id), "device") == 0, "%s: the kind", name);
	CHECK(strlen(magrathea_serviceid_identity_device(id)) > 0, "%s: the device", name);
	CHECK(strlen(magrathea_serviceid_identity_login(id)) > 0, "%s: the login", name);
	CHECK(strcmp(magrathea_serviceid_identity_node(id), "") == 0, "%s: the node", name);
	size_t n = magrathea_serviceid_identity_group_count(id);
	for (size_t i = 0; i < n; i++) CHECK(magrathea_serviceid_identity_group(id, i) != NULL, "%s: group %zu", name, i);
	CHECK(magrathea_serviceid_identity_group(id, n) == NULL, "%s: the group after the end", name);
	CHECK(strcmp(magrathea_serviceid_identity_source(id), "10.87.0.5:51000") == 0, "%s: the source %s", name,
	      magrathea_serviceid_identity_source(id));
	CHECK(strlen(magrathea_serviceid_identity_destination(id)) > 0, "%s: the destination", name);
}

static void testArguments(void) {
	CHECK(magrathea_serviceid_abi_version() == MAGRATHEA_SERVICEID_ABI_VERSION, "abi_version");
	for (int code = -40; code <= 1; code++) CHECK(magrathea_serviceid_strerror(code) != NULL, "strerror %d", code);
	CHECK(magrathea_serviceid_reason(MAGRATHEA_SERVICEID_ERR_BAD_HEADER) != NULL, "reason");
	CHECK(magrathea_serviceid_reason(MAGRATHEA_SERVICEID_OK) == NULL, "reason of OK");
	CHECK(magrathea_serviceid_reason(MAGRATHEA_SERVICEID_ERR_IO) == NULL, "reason of ERR_IO");

	magrathea_serviceid_identity *id = (magrathea_serviceid_identity *)1;
	size_t consumed = 7, need = 7;
	CHECK(magrathea_serviceid_read(NULL, 0, NULL, &consumed, &need, &id) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT,
	      "read without a policy");
	CHECK(id == NULL && consumed == 0 && need == 0, "the outputs are cleared");

	magrathea_serviceid_policy *p = magrathea_serviceid_policy_new();
	// An incomplete policy refuses each header.
	CHECK(magrathea_serviceid_read(NULL, 0, p, NULL, NULL, &id) == MAGRATHEA_SERVICEID_ERR_POLICY, "incomplete");
	CHECK(magrathea_serviceid_policy_check(p) == MAGRATHEA_SERVICEID_ERR_POLICY, "check of an incomplete policy");
	CHECK(magrathea_serviceid_policy_set_network(p, NULL) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "NULL network");
	CHECK(magrathea_serviceid_policy_set_network(p, "abc") == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "short");
	CHECK(magrathea_serviceid_policy_set_service(p, NULL) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "NULL service");
	CHECK(magrathea_serviceid_policy_set_service(p, "") == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "empty service");
	CHECK(magrathea_serviceid_policy_set_service(p, "a\nb") == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "line end");
	CHECK(magrathea_serviceid_policy_set_mode(p, 9) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "mode 9");
	CHECK(magrathea_serviceid_policy_set_chain(p, NULL, 5) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "NULL chain");
	CHECK(magrathea_serviceid_policy_add_prefix(p, "10.0.0.0/33") == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT,
	      "bad prefix");
	CHECK(magrathea_serviceid_policy_add_prefix(p, NULL) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "NULL prefix");
	CHECK(magrathea_serviceid_policy_add_destination(p, "127.0.0.1") == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT,
	      "a destination without a port");
	CHECK(magrathea_serviceid_policy_add_destination(p, NULL) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT,
	      "NULL destination");
	CHECK(magrathea_serviceid_policy_add_destination(p, "127.0.0.1:8080") == 0, "add_destination");
	CHECK(magrathea_serviceid_policy_set_start(p, -1) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "a negative start");
	CHECK(magrathea_serviceid_policy_set_start(p, 1767225600) == 0, "set_start");
	CHECK(magrathea_serviceid_policy_set_peer_address(p, "10.0.0.1") == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT,
	      "address without a port");
	CHECK(magrathea_serviceid_policy_set_peer_fd(p, -1) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "fd -1");
	CHECK(magrathea_serviceid_policy_set_mode(NULL, 1) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "NULL policy");
	CHECK(magrathea_serviceid_policy_dup(NULL) == NULL, "dup of NULL");
	// The test network without the test setting.
	CHECK(magrathea_serviceid_policy_set_network(p, NETWORK) == 0, "network");
	CHECK(magrathea_serviceid_policy_set_service(p, SERVICE) == 0, "service");
	CHECK(magrathea_serviceid_policy_set_chain(p, chain, chainLen) == 0, "chain");
	CHECK(magrathea_serviceid_policy_check(p) == MAGRATHEA_SERVICEID_ERR_WRONG_NETWORK, "the test network");
	magrathea_serviceid_policy_free(p);
	magrathea_serviceid_policy_free(NULL);

	p = newPolicy(NULL);
	CHECK(magrathea_serviceid_read(NULL, 0, p, &consumed, &need, NULL) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT,
	      "NULL out");
	CHECK(magrathea_serviceid_read(NULL, 5, p, &consumed, &need, &id) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT,
	      "NULL buffer with a length");
	CHECK(magrathea_serviceid_read(NULL, 0, p, &consumed, &need, &id) == MAGRATHEA_SERVICEID_NEED_MORE && need == 16,
	      "the length 0: need %zu", need);
	CHECK(magrathea_serviceid_read(NULL, 0, p, NULL, NULL, &id) == MAGRATHEA_SERVICEID_NEED_MORE, "NULL lengths");
	uint8_t big[MAGRATHEA_SERVICEID_MAX_HEADER + 1];
	memset(big, 0, sizeof big);
	CHECK(magrathea_serviceid_read(big, sizeof big, p, &consumed, &need, &id) ==
	          MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT,
	      "a buffer over the maximum");
	CHECK(magrathea_serviceid_read((const uint8_t *)"GET / HTTP/1.1\r\n", 16, p, &consumed, &need, &id) ==
	          MAGRATHEA_SERVICEID_ERR_BAD_HEADER,
	      "HTTP");
	CHECK(magrathea_serviceid_read((const uint8_t *)"GET", 3, p, &consumed, &need, &id) ==
	          MAGRATHEA_SERVICEID_ERR_BAD_HEADER,
	      "the start of HTTP");
	// In use: no change, but a valid chain.
	CHECK(magrathea_serviceid_policy_set_service(p, "other") == MAGRATHEA_SERVICEID_ERR_POLICY, "a change in use");
	CHECK(magrathea_serviceid_policy_set_chain(p, (const uint8_t *)"!!", 2) == MAGRATHEA_SERVICEID_ERR_BAD_CHAIN,
	      "a bad chain in use");
	CHECK(magrathea_serviceid_policy_set_chain(p, chain, chainLen) == 0, "a valid chain in use");
	magrathea_serviceid_policy_free(p);

	// The identity functions with NULL.
	magrathea_serviceid_identity_free(NULL);
	CHECK(magrathea_serviceid_identity_version(NULL) == -1, "version of NULL");
	CHECK(magrathea_serviceid_identity_login(NULL) == NULL, "login of NULL");
	CHECK(magrathea_serviceid_identity_group_count(NULL) == 0, "groups of NULL");
	CHECK(magrathea_serviceid_identity_group(NULL, 0) == NULL, "group of NULL");
	CHECK(magrathea_serviceid_accept(-1, NULL, &id) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "accept -1");
	CHECK(magrathea_serviceid_check_peer(-1, 0) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "check_peer -1");
}

// testCases: each case, each cut of its header.
static void testCases(void) {
	magrathea_serviceid_policy *shared = newPolicy(NULL);
	for (int i = 0; i < ncases; i++) {
		struct tcase *c = &cases[i];
		magrathea_serviceid_policy *p = magrathea_serviceid_policy_dup(shared);
		CHECK(magrathea_serviceid_policy_set_peer_address(p, c->remote) == 0, "%s: the remote %s", c->file, c->remote);
		magrathea_serviceid_identity *id = NULL;
		size_t consumed = 0, need = 0;
		for (size_t n = 0; n < c->len; n++) {
			int rc = readCase(p, c, n, &consumed, &need, &id);
			size_t want = n < 16 ? 16 : c->len;
			CHECK(rc == MAGRATHEA_SERVICEID_NEED_MORE && need == want && id == NULL,
			      "%s cut at %zu: %d, need %zu", c->file, n, rc, need);
		}
		int want = expected(c);
		int rc = readCase(p, c, c->len, &consumed, &need, &id);
		CHECK(rc == want, "%s: %d (%s), not %d", c->file, rc, magrathea_serviceid_strerror(rc), want);
		if (want == MAGRATHEA_SERVICEID_OK) {
			CHECK(id != NULL && consumed == c->len, "%s: the identity, %zu bytes", c->file, consumed);
			if (id != NULL) checkIdentity(id, c->file);
		} else {
			CHECK(id == NULL, "%s: an identity with an error", c->file);
			CHECK(strcmp(magrathea_serviceid_reason(rc), c->reason) == 0, "%s: the reason %s", c->file,
			      magrathea_serviceid_reason(rc));
		}
		magrathea_serviceid_identity_free(id);
		magrathea_serviceid_policy_free(p);
	}
	magrathea_serviceid_policy_free(shared);
}

// The threads: each reads all cases many times with its own copy of one policy.
static magrathea_serviceid_policy *threadPolicy;

static void *worker(void *arg) {
	(void)arg;
	magrathea_serviceid_policy *p = magrathea_serviceid_policy_dup(threadPolicy);
	for (int round = 0; round < 50; round++) {
		for (int i = 0; i < ncases; i++) {
			struct tcase *c = &cases[i];
			CHECK(magrathea_serviceid_policy_set_peer_address(p, c->remote) == 0, "thread: remote");
			magrathea_serviceid_identity *id = NULL;
			int rc = readCase(p, c, c->len, NULL, NULL, &id);
			CHECK(rc == expected(c), "thread: %s: %d", c->file, rc);
			if (id != NULL) CHECK(strlen(magrathea_serviceid_identity_login(id)) > 0, "thread: login");
			magrathea_serviceid_identity_free(id);
		}
	}
	magrathea_serviceid_policy_free(p);
	return NULL;
}

static void testThreads(void) {
	threadPolicy = newPolicy(NULL);
	pthread_t t[16];
	for (int i = 0; i < 16; i++) pthread_create(&t[i], NULL, worker, NULL);
	for (int i = 0; i < 16; i++) pthread_join(t[i], NULL);
	magrathea_serviceid_policy_free(threadPolicy);
}

static const struct tcase *validCase(void) {
	for (int i = 0; i < ncases; i++)
		if (strcmp(cases[i].reason, "-") == 0) return &cases[i];
	fprintf(stderr, "no valid case\n");
	exit(2);
}

// testReplay: through a permitted prefix, the second use of a header is replay, also with a copy of the policy.
static void testReplay(void) {
	const struct tcase *c = validCase();
	magrathea_serviceid_policy *p = newPolicy("192.0.2.0/24");
	CHECK(magrathea_serviceid_policy_set_peer_address(p, "192.0.2.7:1234") == 0, "peer");
	magrathea_serviceid_identity *id = NULL;
	CHECK(readCase(p, c, c->len, NULL, NULL, &id) == MAGRATHEA_SERVICEID_OK, "first");
	magrathea_serviceid_identity_free(id);
	magrathea_serviceid_policy *q = magrathea_serviceid_policy_dup(p);
	CHECK(magrathea_serviceid_policy_set_peer_address(q, "[::ffff:192.0.2.8]:99") == 0, "peer of the copy");
	CHECK(readCase(q, c, c->len, NULL, NULL, &id) == MAGRATHEA_SERVICEID_ERR_REPLAY && id == NULL, "second");
	magrathea_serviceid_policy_free(q);
	magrathea_serviceid_policy_free(p);
}

// tcpPair returns a connected pair of TCP sockets on the loopback.
static void tcpPair(int *client, int *server) {
	int l = socket(AF_INET, SOCK_STREAM, 0);
	struct sockaddr_in a = {.sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK)};
	socklen_t al = sizeof a;
	if (l < 0 || bind(l, (struct sockaddr *)&a, sizeof a) != 0 || listen(l, 1) != 0 ||
	    getsockname(l, (struct sockaddr *)&a, &al) != 0) {
		perror("listen");
		exit(2);
	}
	*client = socket(AF_INET, SOCK_STREAM, 0);
	if (connect(*client, (struct sockaddr *)&a, sizeof a) != 0) {
		perror("connect");
		exit(2);
	}
	*server = accept(l, NULL, NULL);
	close(l);
}

// testAccept: accept reads exactly the header from a TCP connection and leaves the data; a cut header is ERR_IO.
static void testAccept(void) {
	const struct tcase *c = validCase();
	magrathea_serviceid_policy *p = newPolicy("127.0.0.0/8");
	int cl, sv;
	tcpPair(&cl, &sv);
	// The header in pieces, then the data.
	CHECK(write(cl, c->header, 10) == 10, "write");
	CHECK(write(cl, c->header + 10, c->len - 10) == (ssize_t)(c->len - 10), "write");
	CHECK(write(cl, "DATA", 4) == 4, "write");
	magrathea_serviceid_identity *id = NULL;
	int rc = magrathea_serviceid_accept(sv, p, &id);
	CHECK(rc == MAGRATHEA_SERVICEID_OK && id != NULL, "accept: %d %s", rc, magrathea_serviceid_strerror(rc));
	if (id != NULL) checkIdentity(id, "accept");
	magrathea_serviceid_identity_free(id);
	char data[8] = {0};
	CHECK(read(sv, data, sizeof data) == 4 && memcmp(data, "DATA", 4) == 0, "the data after the header");
	close(cl);
	close(sv);

	tcpPair(&cl, &sv);
	CHECK(write(cl, c->header, 20) == 20, "write");
	close(cl);
	CHECK(magrathea_serviceid_accept(sv, p, &id) == MAGRATHEA_SERVICEID_ERR_IO && id == NULL, "a cut header");
	close(sv);

	// The peer from a descriptor: the loopback is not the signed source and is in no prefix of this policy.
	magrathea_serviceid_policy *strict = newPolicy(NULL);
	tcpPair(&cl, &sv);
	CHECK(write(cl, c->header, c->len) == (ssize_t)c->len, "write");
	CHECK(magrathea_serviceid_accept(sv, strict, &id) == MAGRATHEA_SERVICEID_ERR_SRC_MISMATCH, "src-mismatch");
	magrathea_serviceid_policy *q = magrathea_serviceid_policy_dup(strict);
	CHECK(magrathea_serviceid_policy_set_peer_fd(q, sv) == 0, "set_peer_fd");
	CHECK(readCase(q, c, c->len, NULL, NULL, &id) == MAGRATHEA_SERVICEID_ERR_SRC_MISMATCH, "src-mismatch of read");
	close(cl);
	close(sv);
	magrathea_serviceid_policy_free(q);
	magrathea_serviceid_policy_free(strict);
	magrathea_serviceid_policy_free(p);
}

static void testCheckPeer(void) {
	int sv[2];
	if (socketpair(AF_UNIX, SOCK_STREAM, 0, sv) != 0) {
		perror("socketpair");
		exit(2);
	}
	CHECK(magrathea_serviceid_check_peer(sv[0], getuid()) == MAGRATHEA_SERVICEID_OK, "check_peer");
	CHECK(magrathea_serviceid_check_peer(sv[0], getuid() + 1) == MAGRATHEA_SERVICEID_ERR_PEER, "another uid");
	close(sv[0]);
	close(sv[1]);
	int cl, s;
	tcpPair(&cl, &s);
	CHECK(magrathea_serviceid_check_peer(s, getuid()) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "a TCP socket");
	close(cl);
	close(s);
}

// unixHeader writes a header of a unix socket (the family unspecified, one TLV 0xE0) into buf; it returns its length.
static size_t unixHeader(uint8_t *buf, const char *value) {
	static const uint8_t sig[12] = {0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A};
	size_t v = strlen(value), n = 0;
	memcpy(buf, sig, 12);
	n = 12;
	buf[n++] = 0x21; // the version 2, the command PROXY
	buf[n++] = 0x00; // the family unspecified
	buf[n++] = (uint8_t)((3 + v) >> 8);
	buf[n++] = (uint8_t)(3 + v);
	buf[n++] = 0xE0;
	buf[n++] = (uint8_t)(v >> 8);
	buf[n++] = (uint8_t)v;
	memcpy(buf + n, value, v);
	return n + v;
}

// testUnixMode (plan 74 step d, question 635): the mode UNIX needs the uid of the sender; accept and read check it.
static void testUnixMode(void) {
	const char *net = "abababababababababababababababababababababababababababababababab";
	uint8_t h[512];
	size_t n = unixHeader(h, "{\"v\":1,\"network\":\"abababababababababababababababababababababababababababababababab\","
	                         "\"service\":\"web.host1\",\"kind\":\"device\",\"device\":\"laptop\",\"login\":\"alice\"}");
	magrathea_serviceid_policy *p = magrathea_serviceid_policy_new();
	CHECK(magrathea_serviceid_policy_set_mode(p, MAGRATHEA_SERVICEID_MODE_UNIX) == 0, "set_mode");
	CHECK(magrathea_serviceid_policy_set_network(p, net) == 0, "set_network");
	CHECK(magrathea_serviceid_policy_set_service(p, "web.host1") == 0, "set_service");
	CHECK(magrathea_serviceid_policy_set_sender_uid(NULL, 0) == MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT, "NULL");
	magrathea_serviceid_policy *other = magrathea_serviceid_policy_dup(p);
	CHECK(magrathea_serviceid_policy_check(p) == MAGRATHEA_SERVICEID_ERR_POLICY, "the mode UNIX without the sender");
	magrathea_serviceid_policy_free(p);
	p = magrathea_serviceid_policy_new();
	magrathea_serviceid_policy_set_mode(p, MAGRATHEA_SERVICEID_MODE_UNIX);
	magrathea_serviceid_policy_set_network(p, net);
	magrathea_serviceid_policy_set_service(p, "web.host1");
	CHECK(magrathea_serviceid_policy_set_sender_uid(p, getuid()) == 0, "set_sender_uid");
	CHECK(magrathea_serviceid_policy_check(p) == 0, "the mode UNIX with the sender");

	int sv[2];
	magrathea_serviceid_identity *id = NULL;
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
	CHECK(write(sv[1], h, n) == (ssize_t)n, "write");
	CHECK(magrathea_serviceid_accept(sv[0], p, &id) == 0 && id != NULL, "accept of the sender");
	if (id != NULL) {
		CHECK(strcmp(magrathea_serviceid_identity_service(id), "web.host1") == 0, "the service");
		magrathea_serviceid_identity_free(id);
		id = NULL;
	}
	// read: only with the uid that policy_set_peer_fd got from the socket.
	magrathea_serviceid_policy *q = magrathea_serviceid_policy_dup(p);
	CHECK(magrathea_serviceid_read(h, n, q, NULL, NULL, &id) == MAGRATHEA_SERVICEID_ERR_PEER && id == NULL,
	      "read without the peer");
	CHECK(magrathea_serviceid_policy_set_peer_fd(q, sv[0]) == 0, "set_peer_fd");
	CHECK(magrathea_serviceid_read(h, n, q, NULL, NULL, &id) == 0 && id != NULL, "read with the peer");
	magrathea_serviceid_identity_free(id);
	id = NULL;
	magrathea_serviceid_policy_free(q);
	close(sv[0]);
	close(sv[1]);

	// A sender with another uid.
	magrathea_serviceid_policy_set_sender_uid(other, getuid() + 1);
	CHECK(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0, "socketpair");
	CHECK(write(sv[1], h, n) == (ssize_t)n, "write");
	CHECK(magrathea_serviceid_accept(sv[0], other, &id) == MAGRATHEA_SERVICEID_ERR_PEER && id == NULL, "another uid");
	close(sv[0]);
	close(sv[1]);
	// A TCP connection has no uid of the peer: the mode UNIX refuses it.
	int cl, s;
	tcpPair(&cl, &s);
	CHECK(write(cl, h, n) == (ssize_t)n, "write");
	CHECK(magrathea_serviceid_accept(s, p, &id) == MAGRATHEA_SERVICEID_ERR_PEER && id == NULL, "a TCP socket");
	close(cl);
	close(s);
	magrathea_serviceid_policy_free(other);
	magrathea_serviceid_policy_free(p);
}

// testFork: in a child after fork(), each function that needs Go returns ERR_FORKED at once (the child does not
// hang); the functions of C work.
static void testFork(void) {
	const struct tcase *c = validCase();
	magrathea_serviceid_policy *p = newPolicy(NULL);
	pid_t pid = fork();
	if (pid == 0) {
		alarm(10);
		int bad = 0;
		magrathea_serviceid_identity *id = (magrathea_serviceid_identity *)1;
		bad |= magrathea_serviceid_read(c->header, c->len, p, NULL, NULL, &id) != MAGRATHEA_SERVICEID_ERR_FORKED;
		bad |= id != NULL;
		bad |= magrathea_serviceid_accept(0, p, &id) != MAGRATHEA_SERVICEID_ERR_FORKED;
		bad |= magrathea_serviceid_policy_new() != NULL;
		bad |= magrathea_serviceid_policy_dup(p) != NULL;
		bad |= magrathea_serviceid_policy_set_service(p, SERVICE) != MAGRATHEA_SERVICEID_ERR_FORKED;
		bad |= magrathea_serviceid_check_peer(0, 0) != MAGRATHEA_SERVICEID_ERR_FORKED;
		bad |= magrathea_serviceid_abi_version() != 0;
		bad |= magrathea_serviceid_strerror(MAGRATHEA_SERVICEID_ERR_FORKED) == NULL;
		magrathea_serviceid_policy_free(p); // no effect in the child
		_exit(bad ? 1 : 0);
	}
	int status = 0;
	CHECK(waitpid(pid, &status, 0) == pid, "waitpid");
	CHECK(WIFEXITED(status) && WEXITSTATUS(status) == 0, "the child: status %d", status);
	// The parent continues.
	magrathea_serviceid_identity *id = NULL;
	CHECK(magrathea_serviceid_policy_set_peer_address(p, "10.244.1.7:40000") == 0, "peer");
	CHECK(readCase(p, c, c->len, NULL, NULL, &id) == MAGRATHEA_SERVICEID_OK, "the parent after the fork");
	magrathea_serviceid_identity_free(id);
	magrathea_serviceid_policy_free(p);
}

int main(int argc, char **argv) {
	if (argc != 3) {
		fprintf(stderr, "usage: abi_test <directory> <cases>\n");
		return 2;
	}
	chain = readFile(argv[1], "chain", &chainLen);
	FILE *f = fopen(argv[2], "r");
	if (f == NULL) {
		perror(argv[2]);
		return 2;
	}
	while (ncases < MAX_CASES &&
	       fscanf(f, "%255s %63s %63s", cases[ncases].file, cases[ncases].reason, cases[ncases].remote) == 3) {
		cases[ncases].header = readFile(argv[1], cases[ncases].file, &cases[ncases].len);
		ncases++;
	}
	fclose(f);
	CHECK(ncases > 10, "%d cases", ncases);

	testArguments();
	testCases();
	testThreads();
	testReplay();
	testAccept();
	testCheckPeer();
	testUnixMode();
	testFork();

	for (int i = 0; i < ncases; i++) free(cases[i].header);
	free(chain);
	if (failures > 0) {
		fprintf(stderr, "%d failures\n", failures);
		return 1;
	}
	printf("abi_test: %d cases, all checks passed\n", ncases);
	return 0;
}
