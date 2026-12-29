/* The private part of libmagrathea-embed: the layout of the objects. Not installed. */
#ifndef MAGRATHEA_EMBED_INTERNAL_H
#define MAGRATHEA_EMBED_INTERNAL_H

#include <stdint.h>
#include <stddef.h>

#include "magrathea_embed.h"

/* Each object is a cgo.Handle of its Go object. */
struct magrathea_embed_config {
	uintptr_t handle;
};

struct magrathea_embed {
	uintptr_t handle;
};

struct magrathea_listener {
	uintptr_t handle;
};

#endif
