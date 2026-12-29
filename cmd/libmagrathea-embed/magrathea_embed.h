/*
 * libmagrathea-embed: Nebula and the client of Magrathea in the process of an application. The application is an
 * instance of a workload class: a service of the overlay without a port on the host (doc/admin/workload-library.md).
 *
 * The ABI has the version 0 (magrathea_embed_abi_version). An incompatible change changes the soname
 * libmagrathea-embed.so.0, also before 1.0. The objects are opaque: use only the functions. Each function is
 * thread-safe.
 *
 * The library contains the Go runtime and runs threads of its own. Do not fork() without exec() after the load: in a
 * forked child, each function that needs Go returns MAGRATHEA_EMBED_ERR_FORKED. Do not unload the library. A signal
 * handler that the process installs after the load needs SA_ONSTACK and must call the handler of Go before it. Do not
 * load this library and libmagrathea-serviceid into one process (two Go runtimes): magrathea_listener_accept gives
 * the identity of the caller.
 *
 * A connection is one end of a socket pair (AF_UNIX, SOCK_STREAM, with FD_CLOEXEC). A write to a connection that the
 * peer closed gives SIGPIPE: use send() with MSG_NOSIGNAL, or ignore SIGPIPE in the process.
 *
 * SPDX-License-Identifier: MIT OR Apache-2.0
 */
#ifndef MAGRATHEA_EMBED_H
#define MAGRATHEA_EMBED_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The version of the ABI of this header. */
#define MAGRATHEA_EMBED_ABI_VERSION 0

/* The status codes. */
#define MAGRATHEA_EMBED_OK 0
#define MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT (-1) /* a NULL pointer, a value or a length that is not valid */
#define MAGRATHEA_EMBED_ERR_INTERNAL (-2)         /* an error in the library (a panic of Go) */
#define MAGRATHEA_EMBED_ERR_FORKED (-3)           /* the call is in a child after fork() without exec */
#define MAGRATHEA_EMBED_ERR_CONFIG (-4)           /* the configuration or the key directory is refused (the text) */
#define MAGRATHEA_EMBED_ERR_STOPPED (-5)          /* the instance or the listener is stopped or closed */
#define MAGRATHEA_EMBED_ERR_TIMEOUT (-6)          /* the time limit ended */
#define MAGRATHEA_EMBED_ERR_NOT_RUNNING (-7)      /* leave: the first start is not done */
#define MAGRATHEA_EMBED_ERR_FAILED (-8)           /* listen, accept or leave failed (the text) */

/* The levels of the log callback (the levels of log/slog of Go). */
#define MAGRATHEA_EMBED_LOG_DEBUG (-4)
#define MAGRATHEA_EMBED_LOG_INFO 0
#define MAGRATHEA_EMBED_LOG_WARN 4
#define MAGRATHEA_EMBED_LOG_ERROR 8

typedef struct magrathea_embed_config magrathea_embed_config;
typedef struct magrathea_embed magrathea_embed;
typedef struct magrathea_listener magrathea_listener;

/* The log callback: the level and one line of text. The library calls it from its own threads, one call at a time.
 * It must return quickly and must not call the library. */
typedef void (*magrathea_embed_log_fn)(void *ctx, int level, const char *line);

/* The version of the ABI of the library (0). */
int magrathea_embed_abi_version(void);

/* The version of the library ("0.58.0"). Static. */
const char *magrathea_embed_version(void);

/* A static text for a status code (never NULL). */
const char *magrathea_embed_strerror(int code);

/* Releases a text of the library (an error, a status, an identity). NULL is permitted. */
void magrathea_embed_free(char *text);

/*
 * The configuration. Make it with config_new, set it, give it to start, and release it with config_free (start keeps
 * a copy). Each set function copies its value and returns MAGRATHEA_EMBED_OK or MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
 * start checks the combination.
 */
magrathea_embed_config *magrathea_embed_config_new(void);
void magrathea_embed_config_free(magrathea_embed_config *c);
/* The join text of the class (MGJ1:… or a join link): necessary. With a class token, the token is in it. An
 * enrollment refuses a join text after its end. */
int magrathea_embed_config_set_join(magrathea_embed_config *c, const char *join);
/* A class token (mgw_…) in place of the token of the join text; only for the first enrollment. */
int magrathea_embed_config_set_token(magrathea_embed_config *c, const char *token);
/* The ServiceAccount mode: the file of a projected ServiceAccount token (the kubelet renews it), and the name of the
 * class (not necessary with the join text of the class: it has the name). */
int magrathea_embed_config_set_token_file(magrathea_embed_config *c, const char *path);
int magrathea_embed_config_set_class(magrathea_embed_config *c, const char *class_name);
/* The instance name (a DNS label). Not set: the name of the token, else a name of the server node; in the
 * ServiceAccount mode the pod of the token. */
int magrathea_embed_config_set_instance(magrathea_embed_config *c, const char *instance);
/* The key directory: an absolute path (the owner is the user of the process; no access for others). Not set: the keys
 * only in memory, only in the ServiceAccount mode. */
int magrathea_embed_config_set_state_dir(magrathea_embed_config *c, const char *path);
/* The wrapping key of the key directory: 32 bytes, or a file with 32 bytes (for example a credential of systemd in
 * $CREDENTIALS_DIRECTORY). Not set: the state file is not encrypted. */
int magrathea_embed_config_set_wrapping_key(magrathea_embed_config *c, const uint8_t *key, size_t len);
int magrathea_embed_config_set_wrapping_key_file(magrathea_embed_config *c, const char *path);
/* The limit of the open connections of all listeners (1 to 65536; default 1024), with the connections that wait for
 * magrathea_listener_accept (at most 64 for each listener). Over the limit, a new connection ends at once. */
int magrathea_embed_config_set_max_conns(magrathea_embed_config *c, int max_conns);
/* The log callback (NULL: the log goes to stderr). */
int magrathea_embed_config_set_log(magrathea_embed_config *c, magrathea_embed_log_fn fn, void *ctx);

/*
 * Starts an instance and returns at once: the enrollment, or the keys of the key directory, run in the background,
 * with tries after an error (magrathea_embed_status has the last error). A configuration or a key directory that is
 * not valid gives MAGRATHEA_EMBED_ERR_CONFIG. On an error, *error (when error is not NULL) is a text to release with
 * magrathea_embed_free.
 */
int magrathea_embed_start(const magrathea_embed_config *c, magrathea_embed **out, char **error);

/* Waits until Nebula runs (MAGRATHEA_EMBED_OK), at most timeout_ms (-1: no limit). MAGRATHEA_EMBED_ERR_TIMEOUT: the
 * start is not done; the status has the reason. */
int magrathea_embed_wait(magrathea_embed *e, int timeout_ms);

/* The status as JSON, to release with magrathea_embed_free (NULL on an error):
 * {"enrolled":true,"running":true,"device":"dev_…","name":"<instance>.<class>.<zone>",
 *  "not_after":"2027-01-01T00:00:00Z","keys":"file","last_error":""} */
char *magrathea_embed_status(magrathea_embed *e);

/* Opens a listener on a TCP port of the overlay (1 to 65535). It operates before Nebula runs: the port opens with
 * Nebula, and accept waits. A port that is in use gives MAGRATHEA_EMBED_ERR_FAILED (from accept before Nebula runs). */
int magrathea_embed_listen(magrathea_embed *e, uint16_t port, magrathea_listener **out, char **error);

/*
 * Waits for the next connection, at most timeout_ms (-1: no limit). *fd is the end of a socket pair of the
 * application: close it when the connection is done. The library copies the data between the socket pair and the
 * connection of the overlay; it closes the socket pair when the identity of the caller changes. shutdown(fd, SHUT_WR)
 * ends only the data of the application; close(fd) also ends the connection of the overlay (within about one
 * second), and its place in max_conns is free again. *identity_json (when
 * identity_json is not NULL) is the identity of the caller, to release with magrathea_embed_free:
 * {"v":1,"network":"…","service":"<class>","kind":"device","device":"…","login":"…","groups":["…"]}.
 * The kind is "unknown" when the class has no option identity or when the caller is not known.
 */
int magrathea_listener_accept(magrathea_listener *l, int timeout_ms, int *fd, char **identity_json);

/* Closes the listener and releases it (the open connections stay). */
void magrathea_listener_close(magrathea_listener *l);

/* Removes the device of the instance (a scale-down), deletes the keys (the file "instance" of the key directory) and
 * stops the instance. The instance stays allocated: release it with magrathea_embed_stop. */
int magrathea_embed_leave(magrathea_embed *e, int timeout_ms, char **error);

/* Stops the instance (Nebula, the listeners and the open connections) and releases it. The listeners of the instance
 * then give MAGRATHEA_EMBED_ERR_STOPPED; release each with magrathea_listener_close. */
void magrathea_embed_stop(magrathea_embed *e);

#ifdef __cplusplus
}
#endif

#endif
