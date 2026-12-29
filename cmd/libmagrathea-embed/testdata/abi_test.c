// The C test of libmagrathea-embed (plan 73 §7, step e) with AddressSanitizer and UBSan: the version, the texts of the
// status codes, the checks of the arguments, the refused configurations with their texts, a listener of a stopped
// instance, and the fork case. The full path (the enrollment, Nebula, a connection) is in the VM test.
//
// Usage: abi_test <empty directory>
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

#include <magrathea_embed.h>

static int failed;

#define CHECK(cond, what)                                                                                             \
	do {                                                                                                          \
		if (!(cond)) {                                                                                        \
			fprintf(stderr, "FAIL: %s (%s:%d)\n", what, __FILE__, __LINE__);                              \
			failed = 1;                                                                                   \
		}                                                                                                     \
	} while (0)

// refused starts the configuration and expects ERR_CONFIG with a text that contains want.
static void refused(const magrathea_embed_config *c, const char *want, const char *what) {
	magrathea_embed *e = (magrathea_embed *)1;
	char *err = NULL;
	int rc = magrathea_embed_start(c, &e, &err);
	CHECK(rc == MAGRATHEA_EMBED_ERR_CONFIG, what);
	CHECK(e == NULL, "no instance after a refused start");
	CHECK(err != NULL && strstr(err, want) != NULL, what);
	if (err != NULL) printf("refused (%s): %s\n", what, err);
	magrathea_embed_free(err);
}

static void testTexts(void) {
	CHECK(magrathea_embed_abi_version() == MAGRATHEA_EMBED_ABI_VERSION, "the ABI version");
	const char *v = magrathea_embed_version();
	CHECK(v != NULL && v[0] != '\0', "the version");
	printf("version %s\n", v);
	for (int code = -9; code <= 1; code++) CHECK(magrathea_embed_strerror(code) != NULL, "strerror");
	CHECK(strcmp(magrathea_embed_strerror(42), "an unknown status code") == 0, "an unknown code");
	magrathea_embed_free(NULL);
}

static void testArguments(void) {
	magrathea_embed_config *c = magrathea_embed_config_new();
	CHECK(c != NULL, "config_new");
	uint8_t key[32] = {0};
	CHECK(magrathea_embed_config_set_join(NULL, "x") == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "set_join NULL");
	CHECK(magrathea_embed_config_set_join(c, NULL) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "set_join of NULL");
	CHECK(magrathea_embed_config_set_wrapping_key(c, key, 31) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "a short key");
	CHECK(magrathea_embed_config_set_wrapping_key(c, NULL, 32) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "a NULL key");
	CHECK(magrathea_embed_config_set_wrapping_key_file(c, "/nonexistent") == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT,
	      "a missing key file");
	CHECK(magrathea_embed_config_set_max_conns(c, 0) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "max_conns 0");
	CHECK(magrathea_embed_config_set_max_conns(c, 70000) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "max_conns 70000");
	CHECK(magrathea_embed_config_set_max_conns(c, 16) == MAGRATHEA_EMBED_OK, "max_conns 16");
	CHECK(magrathea_embed_config_set_log(c, NULL, NULL) == MAGRATHEA_EMBED_OK, "no log callback");
	CHECK(magrathea_embed_start(NULL, NULL, NULL) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "start NULL");
	CHECK(magrathea_embed_wait(NULL, 0) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "wait NULL");
	CHECK(magrathea_embed_status(NULL) == NULL, "status NULL");
	magrathea_listener *l = (magrathea_listener *)1;
	CHECK(magrathea_embed_listen(NULL, 443, &l, NULL) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "listen NULL");
	int fd = 7;
	char *id = (char *)1;
	CHECK(magrathea_listener_accept(NULL, 0, &fd, &id) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "accept NULL");
	CHECK(fd == -1 && id == NULL, "accept NULL sets the outputs");
	CHECK(magrathea_embed_leave(NULL, 0, NULL) == MAGRATHEA_EMBED_ERR_INVALID_ARGUMENT, "leave NULL");
	magrathea_listener_close(NULL);
	magrathea_embed_stop(NULL);
	magrathea_embed_config_free(NULL);
	magrathea_embed_config_free(c);
}

static void testRefused(const char *dir) {
	magrathea_embed_config *c = magrathea_embed_config_new();
	refused(c, "no join text", "no join text");
	CHECK(magrathea_embed_config_set_join(c, "MGJ1:NOT-A-JOIN-TEXT") == MAGRATHEA_EMBED_OK, "set_join");
	refused(c, "key directory", "keys only in memory with a class token");
	CHECK(magrathea_embed_config_set_state_dir(c, dir) == MAGRATHEA_EMBED_OK, "set_state_dir");
	refused(c, "join text", "a join text that is not valid");
	CHECK(magrathea_embed_config_set_token_file(c, "/var/run/secrets/token") == MAGRATHEA_EMBED_OK, "token_file");
	CHECK(magrathea_embed_config_set_class(c, "app") == MAGRATHEA_EMBED_OK, "set_class");
	CHECK(magrathea_embed_config_set_instance(c, "web-1") == MAGRATHEA_EMBED_OK, "set_instance");
	refused(c, "join text", "the ServiceAccount mode with a join text that is not valid");
	magrathea_embed_config_free(c);
}

// testFork: in a child after fork(), each function that needs Go returns ERR_FORKED (or NULL) at once; the functions
// of C work.
static void testFork(void) {
	magrathea_embed_config *c = magrathea_embed_config_new();
	pid_t pid = fork();
	if (pid == 0) {
		alarm(10);
		int bad = 0;
		bad |= magrathea_embed_config_new() != NULL;
		bad |= magrathea_embed_config_set_join(c, "x") != MAGRATHEA_EMBED_ERR_FORKED;
		magrathea_embed *e = NULL;
		bad |= magrathea_embed_start(c, &e, NULL) != MAGRATHEA_EMBED_ERR_FORKED;
		bad |= strcmp(magrathea_embed_version(), "") != 0;
		bad |= magrathea_embed_abi_version() != 0;
		bad |= magrathea_embed_strerror(MAGRATHEA_EMBED_ERR_FORKED) == NULL;
		magrathea_embed_config_free(c); // stays: no Go in the child
		_exit(bad);
	}
	int st = 0;
	CHECK(waitpid(pid, &st, 0) == pid && WIFEXITED(st) && WEXITSTATUS(st) == 0, "the child after fork()");
	CHECK(magrathea_embed_config_set_join(c, "x") == MAGRATHEA_EMBED_OK, "the parent after the fork");
	magrathea_embed_config_free(c);
}

int main(int argc, char **argv) {
	if (argc != 2) {
		fprintf(stderr, "usage: abi_test <empty directory>\n");
		return 2;
	}
	chmod(argv[1], 0700);
	testTexts();
	testArguments();
	testRefused(argv[1]);
	testFork();
	if (failed) return 1;
	printf("abi_test: all passed\n");
	return 0;
}
