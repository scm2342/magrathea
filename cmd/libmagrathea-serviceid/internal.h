/* The private part of libmagrathea-serviceid: the layout of the objects. Not installed. */
#ifndef MAGRATHEA_SERVICEID_INTERNAL_H
#define MAGRATHEA_SERVICEID_INTERNAL_H

#include <stdint.h>
#include <stddef.h>

#include "magrathea_serviceid.h"

/* A policy is a cgo.Handle of the Go object. */
struct magrathea_serviceid_policy {
	uintptr_t handle;
};

/* An identity: C memory (malloc) that Go fills; identity_free releases it. */
struct magrathea_serviceid_identity {
	int v;
	int attributable;
	char *network;
	char *service;
	char *kind;
	char *device;
	char *node;
	char *login;
	char *source;
	char *destination;
	size_t ngroups;
	char **groups;
	char *json; /* the value of the TLV 0xE0 (plan 74 step e) */
};

#endif
