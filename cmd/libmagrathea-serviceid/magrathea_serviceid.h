/*
 * libmagrathea-serviceid: read and verify the identity of the caller that Magrathea gives to the backend of a
 * service (doc/admin/service-identity-library.md).
 *
 * The ABI has the version 0 (magrathea_serviceid_abi_version). An incompatible change changes the soname
 * libmagrathea-serviceid.so.0, also before 1.0. The objects are opaque: use only the functions.
 *
 * The library contains the Go runtime. Do not load it in a process that forks workers without exec (for example
 * gunicorn --preload, uwsgi, PHP-FPM): in a forked child, each function that needs Go returns
 * MAGRATHEA_SERVICEID_ERR_FORKED. Use the sidecar there. A signal handler that the process installs after the load
 * needs SA_ONSTACK and must call the handler of Go before it. Do not load this library and libmagrathea-embed into
 * one process (two Go runtimes).
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef MAGRATHEA_SERVICEID_H
#define MAGRATHEA_SERVICEID_H

#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The version of the ABI of this header. */
#define MAGRATHEA_SERVICEID_ABI_VERSION 0

/* The maximum length of a header (all bytes). magrathea_serviceid_read refuses a longer buffer. */
#define MAGRATHEA_SERVICEID_MAX_HEADER 11502

/* The status codes. 0: the identity is in *out. 1: the buffer has not the full header. Each negative code: refuse the
 * connection and close it. */
#define MAGRATHEA_SERVICEID_OK 0
#define MAGRATHEA_SERVICEID_NEED_MORE 1
#define MAGRATHEA_SERVICEID_ERR_INVALID_ARGUMENT (-1) /* a NULL pointer, a length or a value that is not valid */
#define MAGRATHEA_SERVICEID_ERR_INTERNAL (-2)         /* an error in the library (a panic of Go) */
#define MAGRATHEA_SERVICEID_ERR_FORKED (-3)           /* the call is in a child after fork() without exec */
#define MAGRATHEA_SERVICEID_ERR_IO (-4)               /* accept: the read failed, or the connection closed */
#define MAGRATHEA_SERVICEID_ERR_TIMEOUT (-5)          /* accept: the header did not come in 10 seconds */
#define MAGRATHEA_SERVICEID_ERR_PEER (-6)             /* the peer has another uid (check_peer, the mode UNIX) */
#define MAGRATHEA_SERVICEID_ERR_POLICY (-7)           /* the policy is not complete, or it is in use */
/* The reason codes of a refused header (magrathea_serviceid_reason gives the name). */
#define MAGRATHEA_SERVICEID_ERR_BAD_HEADER (-20)
#define MAGRATHEA_SERVICEID_ERR_NO_SIGNATURE (-21)
#define MAGRATHEA_SERVICEID_ERR_BAD_SIGNATURE (-22)
#define MAGRATHEA_SERVICEID_ERR_BAD_CHAIN (-23)
#define MAGRATHEA_SERVICEID_ERR_STATEMENT_EXPIRED (-24)
#define MAGRATHEA_SERVICEID_ERR_WRONG_NETWORK (-25)
#define MAGRATHEA_SERVICEID_ERR_WRONG_SERVICE (-26)
#define MAGRATHEA_SERVICEID_ERR_CLOCK (-27)
#define MAGRATHEA_SERVICEID_ERR_SRC_MISMATCH (-28)
#define MAGRATHEA_SERVICEID_ERR_REPLAY (-29)
#define MAGRATHEA_SERVICEID_ERR_OLD_READER (-30)
#define MAGRATHEA_SERVICEID_ERR_WRONG_DESTINATION (-31)
#define MAGRATHEA_SERVICEID_ERR_BEFORE_START (-32)

/* The modes of a policy. TCP (the default): the signed header (the TLV 0xE1) of a Kubernetes proxy or of the proxy of
 * a device service. UNIX: the header of a unix socket (without 0xE1) from the proxy of a device or from the sidecar;
 * the policy needs the uid of the sender (policy_set_sender_uid), and the library checks the sender itself. */
#define MAGRATHEA_SERVICEID_MODE_TCP 1
#define MAGRATHEA_SERVICEID_MODE_UNIX 2

typedef struct magrathea_serviceid_policy magrathea_serviceid_policy;
typedef struct magrathea_serviceid_identity magrathea_serviceid_identity;

/* The version of the ABI of the library (0). */
int magrathea_serviceid_abi_version(void);

/* A static text for a status code (never NULL). */
const char *magrathea_serviceid_strerror(int code);

/* The reason code of a refused header ("bad-header", "clock", ...), the same as in the log of the sidecar; NULL for
 * a code that is not a reason code. Static. */
const char *magrathea_serviceid_reason(int code);

/*
 * The policy: the configuration of the checks, and the replay cache. Make it with policy_new, set it, and use it for
 * all connections of a backend. Thread-safe. After the first read, accept or check, only the chain and the peer can
 * change (else MAGRATHEA_SERVICEID_ERR_POLICY).
 */
magrathea_serviceid_policy *magrathea_serviceid_policy_new(void);
void magrathea_serviceid_policy_free(magrathea_serviceid_policy *p);
/* A second policy object with the same configuration and the same replay cache, and its own peer: one for each
 * connection, for magrathea_serviceid_read from more than one thread. Free it with policy_free. */
magrathea_serviceid_policy *magrathea_serviceid_policy_dup(const magrathea_serviceid_policy *p);
/* MAGRATHEA_SERVICEID_MODE_TCP or MAGRATHEA_SERVICEID_MODE_UNIX. */
int magrathea_serviceid_policy_set_mode(magrathea_serviceid_policy *p, int mode);
/* The pinned network fingerprint (64 hex digits). Required. */
int magrathea_serviceid_policy_set_network(magrathea_serviceid_policy *p, const char *fingerprint);
/* The field service. Mode TCP: <service>.<device> (a service of a device) or <service>.<namespace>.<cluster>. Mode
 * UNIX: the name of the service of a device. Required. */
int magrathea_serviceid_policy_set_service(magrathea_serviceid_policy *p, const char *service);
/* The chain file (the key chain of the ConfigMap magrathea-identity). Required in the mode TCP. After the first use,
 * a new chain replaces the old one only when it is valid. */
int magrathea_serviceid_policy_set_chain(magrathea_serviceid_policy *p, const uint8_t *chain, size_t len);
/* A permitted source prefix behind a NAT ("10.0.0.0/8"). A connection from it needs not have the signed source; the
 * replay cache then refuses the same header a second time. */
int magrathea_serviceid_policy_add_prefix(magrathea_serviceid_policy *p, const char *prefix);
/* An address that the proxy connects to ("127.0.0.1:8080"); more than one is possible. With it, a header for another
 * address is refused. A backend on the host of the proxy needs it and set_start: all processes of a host have the same
 * source address, and without them, a header with a loopback source is refused. Behind a published port, it is the
 * published address. */
int magrathea_serviceid_policy_add_destination(magrathea_serviceid_policy *p, const char *address);
/* The time after the backend opened its port, in Unix seconds (time(NULL) after listen()). A header of this second or
 * before it is refused: another local process could have the port before the backend. 0: no check (a header with a
 * loopback source is refused). */
int magrathea_serviceid_policy_set_start(magrathea_serviceid_policy *p, int64_t seconds);
/* 1: accept the test network of magrathea-serviceid testheader (its keys are public). Only for tests. */
int magrathea_serviceid_policy_set_test_anchor(magrathea_serviceid_policy *p, int on);
/* The mode UNIX: the uid of the sender (the user magrathea-services, or the uid of the sidecar). Necessary in the mode
 * UNIX: without it, the policy is not complete (MAGRATHEA_SERVICEID_ERR_POLICY). accept and read refuse a sender with
 * another uid (MAGRATHEA_SERVICEID_ERR_PEER). */
int magrathea_serviceid_policy_set_sender_uid(magrathea_serviceid_policy *p, uid_t uid);
/* The remote address of the connection for magrathea_serviceid_read: from getpeername(fd) of a connected socket (an
 * IPv4-mapped address is taken as IPv4; on a unix socket also the uid of the peer, for the mode UNIX), or as a text
 * ("10.0.0.5:4000", "[fd00::5]:4000"; the mode UNIX refuses a read without the uid of the peer). */
int magrathea_serviceid_policy_set_peer_fd(magrathea_serviceid_policy *p, int fd);
int magrathea_serviceid_policy_set_peer_address(magrathea_serviceid_policy *p, const char *address);
/* Completes the policy and reports an error of the configuration (for example of the chain) before the first
 * connection. */
int magrathea_serviceid_policy_check(magrathea_serviceid_policy *p);

/*
 * Reads the header from the first len bytes of buf (at most MAGRATHEA_SERVICEID_MAX_HEADER). *out is NULL before
 * each check. MAGRATHEA_SERVICEID_OK: *out has the identity, and *consumed the length of the header (the data of the
 * connection starts after it). MAGRATHEA_SERVICEID_NEED_MORE: read more bytes; *need is the length that the buffer
 * must have (16 before the first 16 bytes are there). consumed and need can be NULL.
 */
int magrathea_serviceid_read(const uint8_t *buf, size_t len, const magrathea_serviceid_policy *p, size_t *consumed,
                             size_t *need, magrathea_serviceid_identity **out);

/* Reads exactly the header from the connected socket fd (blocking or not), in at most 10 seconds, and gets the
 * remote address with getpeername. The data after the header stays in the socket. */
int magrathea_serviceid_accept(int fd, const magrathea_serviceid_policy *p, magrathea_serviceid_identity **out);

/* Checks the peer credentials (SO_PEERCRED) of a unix socket connection: MAGRATHEA_SERVICEID_OK when the sender has
 * the uid. accept and read of the mode UNIX check it too; an event loop can use it before the first read. */
int magrathea_serviceid_check_peer(int fd, uid_t uid);

/*
 * The identity: read-only. The strings end with NUL and live until identity_free; an absent field is "". A function
 * with a NULL identity returns NULL, 0 or -1.
 */
void magrathea_serviceid_identity_free(magrathea_serviceid_identity *id);
int magrathea_serviceid_identity_version(const magrathea_serviceid_identity *id);
/* 1 when the kind is device or node (the proxy confirmed the caller); 0 for the kind unknown. */
int magrathea_serviceid_identity_attributable(const magrathea_serviceid_identity *id);
const char *magrathea_serviceid_identity_network(const magrathea_serviceid_identity *id);
const char *magrathea_serviceid_identity_service(const magrathea_serviceid_identity *id);
const char *magrathea_serviceid_identity_kind(const magrathea_serviceid_identity *id);
const char *magrathea_serviceid_identity_device(const magrathea_serviceid_identity *id);
const char *magrathea_serviceid_identity_node(const magrathea_serviceid_identity *id);
const char *magrathea_serviceid_identity_login(const magrathea_serviceid_identity *id);
size_t magrathea_serviceid_identity_group_count(const magrathea_serviceid_identity *id);
/* NULL when i is not below the count. */
const char *magrathea_serviceid_identity_group(const magrathea_serviceid_identity *id, size_t i);
/* The overlay addresses of the caller and of the service ("10.87.0.5:51000"); "" when the header has none. */
const char *magrathea_serviceid_identity_source(const magrathea_serviceid_identity *id);
const char *magrathea_serviceid_identity_destination(const magrathea_serviceid_identity *id);
/* The identity as JSON: the value of the TLV 0xE0 ("v":1, the fields above, without the addresses), the form that
 * libmagrathea-embed gives too. */
const char *magrathea_serviceid_identity_json(const magrathea_serviceid_identity *id);

#ifdef __cplusplus
}
#endif

#endif /* MAGRATHEA_SERVICEID_H */
