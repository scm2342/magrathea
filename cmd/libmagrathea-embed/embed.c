//go:build linux

// The C part of libmagrathea-embed (plan 73 §7, ADR-0098): the exported functions check the fork and the pointers
// before they enter Go; the texts of the status codes and the free of a text.

#define _GNU_SOURCE
#include <pthread.h>
#include <stdlib.h>
#include <unistd.h>

#include "internal.h"
#include "_cgo_export.h"

// The fields of magrathea_go_config_set_text (lib.go).
enum { FIELD_JOIN, FIELD_TOKEN, FIELD_TOKEN_FILE, FIELD_CLASS, FIELD_INSTANCE, FIELD_STATE_DIR };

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

int magrathea_embed_abi_version(void) { return MAGRATHEA_EMBED_ABI_VERSION; }

const char *magrathea_embed_version(void) {
	if (magrathea_forked()) return "";
	return magrathea_go_version();
}

const char *magrathea_embed_strerror(int code) {
	switch (code) {
	case MAGRATHEA_EMBED_OK: return "done";
	case MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT: return "an argument is not valid";
	case MAGRATHEA_EMBED_ERR_INTERNAL: return "an internal error of the library";
	case MAGRATHEA_EMBED_ERR_FORKED: return "the call is in a child after fork() without exec";
	case MAGRATHEA_EMBED_ERR_CONFIG: return "the configuration or the key directory is refused";
	case MAGRATHEA_EMBED_ERR_STOPPED: return "the instance or the listener is stopped";
	case MAGRATHEA_EMBED_ERR_TIMEOUT: return "the time limit ended";
	case MAGRATHEA_EMBED_ERR_NOT_RUNNING: return "the first start of the instance is not done";
	case MAGRATHEA_EMBED_ERR_FAILED: return "the operation failed";
	}
	return "an unknown status code";
}

void magrathea_embed_free(char *text) { free(text); }

// The configuration: each function checks the fork, then Go checks the arguments.

magrathea_embed_config *magrathea_embed_config_new(void) {
	if (magrathea_forked()) return NULL;
	return magrathea_go_config_new();
}

void magrathea_embed_config_free(magrathea_embed_config *c) {
	// In a forked child, the object stays (Go does not run there).
	if (c == NULL || magrathea_forked()) return;
	magrathea_go_config_free(c);
}

static int set_text(magrathea_embed_config *c, int field, const char *v) {
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (c == NULL || v == NULL) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	return magrathea_go_config_set_text(c, field, (char *)v);
}

int magrathea_embed_config_set_join(magrathea_embed_config *c, const char *join) {
	return set_text(c, FIELD_JOIN, join);
}

int magrathea_embed_config_set_token(magrathea_embed_config *c, const char *token) {
	return set_text(c, FIELD_TOKEN, token);
}

int magrathea_embed_config_set_token_file(magrathea_embed_config *c, const char *path) {
	return set_text(c, FIELD_TOKEN_FILE, path);
}

int magrathea_embed_config_set_class(magrathea_embed_config *c, const char *class_name) {
	return set_text(c, FIELD_CLASS, class_name);
}

int magrathea_embed_config_set_instance(magrathea_embed_config *c, const char *instance) {
	return set_text(c, FIELD_INSTANCE, instance);
}

int magrathea_embed_config_set_state_dir(magrathea_embed_config *c, const char *path) {
	return set_text(c, FIELD_STATE_DIR, path);
}

int magrathea_embed_config_set_wrapping_key(magrathea_embed_config *c, const uint8_t *key, size_t len) {
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (c == NULL || key == NULL) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	return magrathea_go_config_set_wrapping_key(c, (uint8_t *)key, len);
}

int magrathea_embed_config_set_wrapping_key_file(magrathea_embed_config *c, const char *path) {
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (c == NULL || path == NULL) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	return magrathea_go_config_set_wrapping_key_file(c, (char *)path);
}

int magrathea_embed_config_set_max_conns(magrathea_embed_config *c, int max_conns) {
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (c == NULL) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	return magrathea_go_config_set_max_conns(c, max_conns);
}

int magrathea_embed_config_set_log(magrathea_embed_config *c, magrathea_embed_log_fn fn, void *ctx) {
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (c == NULL) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	return magrathea_go_config_set_log(c, fn, ctx);
}

// The instance.

int magrathea_embed_start(const magrathea_embed_config *c, magrathea_embed **out, char **error) {
	if (error != NULL) *error = NULL;
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (c == NULL || out == NULL) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	*out = NULL;
	return magrathea_go_start((magrathea_embed_config *)c, out, error);
}

int magrathea_embed_wait(magrathea_embed *e, int timeout_ms) {
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (e == NULL || timeout_ms < -1) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	return magrathea_go_wait(e, timeout_ms);
}

char *magrathea_embed_status(magrathea_embed *e) {
	if (e == NULL || magrathea_forked()) return NULL;
	return magrathea_go_status(e);
}

int magrathea_embed_listen(magrathea_embed *e, uint16_t port, magrathea_listener **out, char **error) {
	if (error != NULL) *error = NULL;
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (e == NULL || out == NULL || port == 0) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	*out = NULL;
	return magrathea_go_listen(e, port, out, error);
}

int magrathea_listener_accept(magrathea_listener *l, int timeout_ms, int *fd, char **identity_json) {
	if (identity_json != NULL) *identity_json = NULL;
	if (fd != NULL) *fd = -1;
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (l == NULL || fd == NULL || timeout_ms < -1) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	return magrathea_go_accept(l, timeout_ms, fd, identity_json);
}

void magrathea_listener_close(magrathea_listener *l) {
	if (l == NULL || magrathea_forked()) return;
	magrathea_go_listener_close(l);
}

int magrathea_embed_leave(magrathea_embed *e, int timeout_ms, char **error) {
	if (error != NULL) *error = NULL;
	if (magrathea_forked()) return MAGRATHEA_EMBED_ERR_FORKED;
	if (e == NULL || timeout_ms < -1) return MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT;
	return magrathea_go_leave(e, timeout_ms, error);
}

void magrathea_embed_stop(magrathea_embed *e) {
	if (e == NULL || magrathea_forked()) return;
	magrathea_go_stop(e);
}
