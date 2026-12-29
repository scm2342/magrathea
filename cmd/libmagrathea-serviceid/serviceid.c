//go:build linux

// The C part of libmagrathea-serviceid (plan 66 §9, ADR-0098): the exported functions check the fork before they
// enter Go; the accessors and the free of an identity, the texts, and the read loop of accept. No parser: Go checks
// each byte of a header (magrathea_go_read).

#define _GNU_SOURCE
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

#include "internal.h"
#include "_cgo_export.h"

// The time limit of accept (the HeaderTimeout of pkg/serviceid).
#define MAGRATHEA_ACCEPT_TIMEOUT_MS 10000

static pid_t magrathea_pid;
static volatile int magrathea_child;

static void magrathea_atfork_child(void) { magrathea_child = 1; }

__attribute__((constructor)) static void magrathea_init(void) {
	magrathea_pid = getpid();
	pthread_atfork(NULL, NULL, magrathea_atfork_child);
}

// magrathea_forked reports whether the process is a child after fork() of the process that loaded the library. The
// pid also covers a clone without the handlers of pthread_atfork.
static int magrathea_forked(void) { return magrathea_child || getpid() != magrathea_pid; }

int magrathea_serviceid_abi_version(void) { return MAGRATHEA_SERVICEID_ABI_VERSION; }

const char *magrathea_serviceid_reason(int code) {
	switch (code) {
	case MAGRATHEA_SERVICEID_ERR_BAD_HEADER: return "bad-header";
	case MAGRATHEA_SERVICEID_ERR_NO_SIGNATURE: return "no-signature";
	case MAGRATHEA_SERVICEID_ERR_BAD_SIGNATURE: return "bad-signature";
	case MAGRATHEA_SERVICEID_ERR_BAD_CHAIN: return "bad-chain";
	case MAGRATHEA_SERVICEID_ERR_STATEMENT_EXPIRED: return "statement-expired";
	case MAGRATHEA_SERVICEID_ERR_WRONG_NETWORK: return "wrong-network";
	case MAGRATHEA_SERVICEID_ERR_WRONG_SERVICE: return "wrong-service";
	case MAGRATHEA_SERVICEID_ERR_CLOCK: return "clock";
	case MAGRATHEA_SERVICEID_ERR_SRC_MISMATCH: return "src-mismatch";
	case MAGRATHEA_SERVICEID_ERR_REPLAY: return "replay";
	case MAGRATHEA_SERVICEID_ERR_OLD_READER: return "old-reader";
	case MAGRATHEA_SERVICEID_ERR_WRONG_DESTINATION: return "wrong-destination";
	case MAGRATHEA_SERVICEID_ERR_BEFORE_START: return "before-start";
	}
	return NULL;
}

const char *magrathea_serviceid_strerror(int code) {
	switch (code) {
	case MAGRATHEA_SERVICEID_OK: return "the header is valid";
	case MAGRATHEA_SERVICEID_NEED_MORE: return "the buffer has not the full header: read more bytes";
	case MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT: return "an argument is not valid";
	case MAGRATHEA_SERVICEID_ERR_INTERNAL: return "an internal error of the library";
	case MAGRATHEA_SERVICEID_ERR_FORKED:
		return "the call is in a child after fork() without exec: use the sidecar for a server that forks workers";
	case MAGRATHEA_SERVICEID_ERR_IO: return "the read of the header failed, or the connection closed";
	case MAGRATHEA_SERVICEID_ERR_TIMEOUT: return "the header did not come in 10 seconds";
	case MAGRATHEA_SERVICEID_ERR_PEER: return "the sender has another uid";
	case MAGRATHEA_SERVICEID_ERR_POLICY: return "the policy is not complete, or it is in use and can not change";
	case MAGRATHEA_SERVICEID_ERR_BAD_HEADER: return "bad-header: the header is not in the format";
	case MAGRATHEA_SERVICEID_ERR_NO_SIGNATURE: return "no-signature: the header has no signature";
	case MAGRATHEA_SERVICEID_ERR_BAD_SIGNATURE: return "bad-signature: the signature or a hash is not valid";
	case MAGRATHEA_SERVICEID_ERR_BAD_CHAIN: return "bad-chain: the chain does not lead to the pinned network";
	case MAGRATHEA_SERVICEID_ERR_STATEMENT_EXPIRED: return "statement-expired: the statement of the proxy is expired";
	case MAGRATHEA_SERVICEID_ERR_WRONG_NETWORK: return "wrong-network: the header is for another network";
	case MAGRATHEA_SERVICEID_ERR_WRONG_SERVICE: return "wrong-service: the header is for another service";
	case MAGRATHEA_SERVICEID_ERR_CLOCK: return "clock: the time of the header is not near the clock; check the NTP";
	case MAGRATHEA_SERVICEID_ERR_SRC_MISMATCH:
		return "src-mismatch: the signed source is not the remote address; a NAT: use the sidecar or a prefix";
	case MAGRATHEA_SERVICEID_ERR_REPLAY: return "replay: the same header came again";
	case MAGRATHEA_SERVICEID_ERR_OLD_READER: return "old-reader: the header has a newer version; update the library";
	case MAGRATHEA_SERVICEID_ERR_WRONG_DESTINATION: return "wrong-destination: the header is for another address";
	case MAGRATHEA_SERVICEID_ERR_BEFORE_START:
		return "before-start: the time of the header is not after the start of the backend";
	}
	return "an unknown status code";
}

// The policy: each function checks the fork, then Go checks the arguments.

magrathea_serviceid_policy *magrathea_serviceid_policy_new(void) {
	if (magrathea_forked()) return NULL;
	return magrathea_go_policy_new();
}

void magrathea_serviceid_policy_free(magrathea_serviceid_policy *p) {
	// In a forked child, the object stays (Go does not run there).
	if (p == NULL || magrathea_forked()) return;
	magrathea_go_policy_free(p);
}

magrathea_serviceid_policy *magrathea_serviceid_policy_dup(const magrathea_serviceid_policy *p) {
	if (p == NULL || magrathea_forked()) return NULL;
	return magrathea_go_policy_dup((magrathea_serviceid_policy *)p);
}

int magrathea_serviceid_policy_set_mode(magrathea_serviceid_policy *p, int mode) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_mode(p, mode);
}

int magrathea_serviceid_policy_set_network(magrathea_serviceid_policy *p, const char *fingerprint) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL || fingerprint == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_network(p, (char *)fingerprint);
}

int magrathea_serviceid_policy_set_service(magrathea_serviceid_policy *p, const char *service) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL || service == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_service(p, (char *)service);
}

int magrathea_serviceid_policy_set_chain(magrathea_serviceid_policy *p, const uint8_t *chain, size_t len) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL || (chain == NULL && len > 0)) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_chain(p, (uint8_t *)chain, len);
}

int magrathea_serviceid_policy_add_prefix(magrathea_serviceid_policy *p, const char *prefix) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL || prefix == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_add_prefix(p, (char *)prefix);
}

int magrathea_serviceid_policy_add_destination(magrathea_serviceid_policy *p, const char *address) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL || address == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_add_destination(p, (char *)address);
}

int magrathea_serviceid_policy_set_start(magrathea_serviceid_policy *p, int64_t seconds) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL || seconds < 0) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_start(p, seconds);
}

int magrathea_serviceid_policy_set_test_anchor(magrathea_serviceid_policy *p, int on) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_test_anchor(p, on);
}

int magrathea_serviceid_policy_set_peer_fd(magrathea_serviceid_policy *p, int fd) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL || fd < 0) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_peer_fd(p, fd);
}

int magrathea_serviceid_policy_set_sender_uid(magrathea_serviceid_policy *p, uid_t uid) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_sender_uid(p, uid);
}

int magrathea_serviceid_policy_set_peer_address(magrathea_serviceid_policy *p, const char *address) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL || address == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_set_peer_address(p, (char *)address);
}

int magrathea_serviceid_policy_check(magrathea_serviceid_policy *p) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (p == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_policy_check(p);
}

// The read.

int magrathea_serviceid_read(const uint8_t *buf, size_t len, const magrathea_serviceid_policy *p, size_t *consumed,
                             size_t *need, magrathea_serviceid_identity **out) {
	if (out != NULL) *out = NULL;
	if (consumed != NULL) *consumed = 0;
	if (need != NULL) *need = 0;
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	// Go makes a slice only of a buffer that can be a header.
	if (out == NULL || p == NULL || (buf == NULL && len > 0) || len > MAGRATHEA_SERVICEID_MAX_HEADER)
		return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_read((uint8_t *)buf, len, (magrathea_serviceid_policy *)p, -1, consumed, need, out);
}

// magrathea_read_some reads up to n bytes into buf before the deadline (CLOCK_MONOTONIC): the count, or a status
// code (ERR_TIMEOUT, ERR_IO).
static long magrathea_read_some(int fd, uint8_t *buf, size_t n, const struct timespec *deadline) {
	for (;;) {
		struct timespec now;
		clock_gettime(CLOCK_MONOTONIC, &now);
		long long ms = (long long)(deadline->tv_sec - now.tv_sec) * 1000 + (deadline->tv_nsec - now.tv_nsec) / 1000000;
		if (ms <= 0) return MAGRATHEA_SERVICEID_ERR_TIMEOUT;
		struct pollfd pfd = {.fd = fd, .events = POLLIN};
		int r = poll(&pfd, 1, (int)ms);
		if (r < 0) {
			if (errno == EINTR) continue;
			return MAGRATHEA_SERVICEID_ERR_IO;
		}
		if (r == 0) return MAGRATHEA_SERVICEID_ERR_TIMEOUT;
		ssize_t got = read(fd, buf, n);
		if (got > 0) return (long)got;
		if (got == 0) return MAGRATHEA_SERVICEID_ERR_IO;
		if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
		return MAGRATHEA_SERVICEID_ERR_IO;
	}
}

int magrathea_serviceid_accept(int fd, const magrathea_serviceid_policy *p, magrathea_serviceid_identity **out) {
	if (out != NULL) *out = NULL;
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (fd < 0 || p == NULL || out == NULL) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	uint8_t *buf = malloc(MAGRATHEA_SERVICEID_MAX_HEADER);
	if (buf == NULL) return MAGRATHEA_SERVICEID_ERR_INTERNAL;
	struct timespec deadline;
	clock_gettime(CLOCK_MONOTONIC, &deadline);
	deadline.tv_sec += MAGRATHEA_ACCEPT_TIMEOUT_MS / 1000;
	// Read exactly the bytes that Go asks for: first 16, then the length of the header. Go checks each part.
	size_t have = 0, want = 16;
	int rc;
	for (;;) {
		while (have < want) {
			long got = magrathea_read_some(fd, buf + have, want - have, &deadline);
			if (got < 0) {
				free(buf);
				return (int)got;
			}
			have += (size_t)got;
		}
		size_t consumed = 0, need = 0;
		rc = magrathea_go_read(buf, have, (magrathea_serviceid_policy *)p, fd, &consumed, &need, out);
		if (rc != MAGRATHEA_SERVICEID_NEED_MORE) break;
		if (need <= have || need > MAGRATHEA_SERVICEID_MAX_HEADER) {
			rc = MAGRATHEA_SERVICEID_ERR_INTERNAL;
			break;
		}
		want = need;
	}
	free(buf);
	return rc;
}

int magrathea_serviceid_check_peer(int fd, uid_t uid) {
	if (magrathea_forked()) return MAGRATHEA_SERVICEID_ERR_FORKED;
	if (fd < 0) return MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT;
	return magrathea_go_check_peer(fd, uid);
}

// The identity: only C.

void magrathea_serviceid_identity_free(magrathea_serviceid_identity *id) {
	if (id == NULL) return;
	free(id->network);
	free(id->service);
	free(id->kind);
	free(id->device);
	free(id->node);
	free(id->login);
	free(id->source);
	free(id->destination);
	for (size_t i = 0; i < id->ngroups; i++) free(id->groups[i]);
	free(id->groups);
	free(id->json);
	free(id);
}

int magrathea_serviceid_identity_version(const magrathea_serviceid_identity *id) { return id ? id->v : -1; }
int magrathea_serviceid_identity_attributable(const magrathea_serviceid_identity *id) {
	return id ? id->attributable : 0;
}
const char *magrathea_serviceid_identity_network(const magrathea_serviceid_identity *id) {
	return id ? id->network : NULL;
}
const char *magrathea_serviceid_identity_service(const magrathea_serviceid_identity *id) {
	return id ? id->service : NULL;
}
const char *magrathea_serviceid_identity_kind(const magrathea_serviceid_identity *id) { return id ? id->kind : NULL; }
const char *magrathea_serviceid_identity_device(const magrathea_serviceid_identity *id) {
	return id ? id->device : NULL;
}
const char *magrathea_serviceid_identity_node(const magrathea_serviceid_identity *id) { return id ? id->node : NULL; }
const char *magrathea_serviceid_identity_login(const magrathea_serviceid_identity *id) {
	return id ? id->login : NULL;
}
size_t magrathea_serviceid_identity_group_count(const magrathea_serviceid_identity *id) {
	return id ? id->ngroups : 0;
}
const char *magrathea_serviceid_identity_group(const magrathea_serviceid_identity *id, size_t i) {
	return id && i < id->ngroups ? id->groups[i] : NULL;
}
const char *magrathea_serviceid_identity_source(const magrathea_serviceid_identity *id) {
	return id ? id->source : NULL;
}
const char *magrathea_serviceid_identity_destination(const magrathea_serviceid_identity *id) {
	return id ? id->destination : NULL;
}
const char *magrathea_serviceid_identity_json(const magrathea_serviceid_identity *id) {
	return id ? id->json : NULL;
}
