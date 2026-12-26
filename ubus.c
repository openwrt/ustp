/*
 * ustp - OpenWrt STP/RSTP/MSTP daemon
 * Copyright (C) 2021 Felix Fietkau <nbd@nbd.name>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License version 2
 * as published by the Free Software Foundation
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 */
#include <errno.h>
#include <poll.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>
#include <libubus.h>
#include <libubox/uloop.h>
#include "log.h"
#include "config.h"
#include "mstp.h"
#include "worker.h"
#include "ubus.h"

struct blob_buf b;
static uint32_t netifd_id;
static bool stopping;
static bool handoff_pending;

enum bridge_config_attr {
	BRIDGE_CONFIG_NAME,
	BRIDGE_CONFIG_PROTO,
	BRIDGE_CONFIG_FWD_DELAY,
	BRIDGE_CONFIG_HELLO_TIME,
	BRIDGE_CONFIG_MAX_AGE,
	BRIDGE_CONFIG_AGEING_TIME,
	BRIDGE_CONFIG_PRIORITY,
	__BRIDGE_CONFIG_MAX
};

static const struct blobmsg_policy bridge_config_policy[__BRIDGE_CONFIG_MAX] = {
	[BRIDGE_CONFIG_NAME] = { "name", BLOBMSG_TYPE_STRING },
	[BRIDGE_CONFIG_PROTO] = { "proto", BLOBMSG_TYPE_STRING },
	[BRIDGE_CONFIG_FWD_DELAY] = { "forward_delay", BLOBMSG_TYPE_INT32 },
	[BRIDGE_CONFIG_HELLO_TIME] = { "hello_time", BLOBMSG_TYPE_INT32 },
	[BRIDGE_CONFIG_MAX_AGE] = { "max_age", BLOBMSG_TYPE_INT32 },
	[BRIDGE_CONFIG_AGEING_TIME] = { "ageing_time", BLOBMSG_TYPE_INT32 },
	[BRIDGE_CONFIG_PRIORITY] = { "priority", BLOBMSG_TYPE_INT32 },
};

static bool
ubus_set_bridge_config(struct blob_attr *attr, uint32_t owner)
{
	struct blob_attr *tb[__BRIDGE_CONFIG_MAX], *cur;
	struct bridge_config *cfg;
	CIST_BridgeConfig *bc;

	blobmsg_parse(bridge_config_policy, __BRIDGE_CONFIG_MAX, tb,
		      blobmsg_data(attr), blobmsg_len(attr));

	cur = tb[BRIDGE_CONFIG_NAME];
	if (!cur)
		return false;

	bridge_config_expire();
	cfg = bridge_config_get(blobmsg_get_string(cur), true);

	/* stp_init can precede link creation. Bind the name to the actual
	 * interface when bridge-stp enables it. */
	if (owner) {
		cfg->netifd_id = owner;
		cfg->netifd_ifindex = 0;
	}

	/* the bridge identifier carries the priority in steps of 4096 */
	cfg->priority = DEFAULT_BRIDGE_PRIORITY;
	if ((cur = tb[BRIDGE_CONFIG_PRIORITY]) != NULL)
		cfg->priority = blobmsg_get_u32(cur) >> 12;

	bc = &cfg->config;
	bc->protocol_version = protoRSTP;
	bc->set_protocol_version = true;

	if ((cur = tb[BRIDGE_CONFIG_PROTO]) != NULL) {
		const char *proto = blobmsg_get_string(cur);

		if (!strcmp(proto, "mstp"))
			bc->protocol_version = protoMSTP;
		else if (!strcmp(proto, "stp"))
			bc->protocol_version = protoSTP;
	}

	if ((cur = tb[BRIDGE_CONFIG_FWD_DELAY]) != NULL) {
		bc->bridge_forward_delay = blobmsg_get_u32(cur);
		bc->set_bridge_forward_delay = true;
	}

	if ((cur = tb[BRIDGE_CONFIG_HELLO_TIME]) != NULL) {
		bc->bridge_hello_time = blobmsg_get_u32(cur);
		bc->set_bridge_hello_time = true;
	}

	if ((cur = tb[BRIDGE_CONFIG_AGEING_TIME]) != NULL) {
		bc->bridge_ageing_time = blobmsg_get_u32(cur);
		bc->set_bridge_ageing_time = true;
	}

	if ((cur = tb[BRIDGE_CONFIG_MAX_AGE]) != NULL) {
		bc->bridge_max_age = blobmsg_get_u32(cur);
		bc->set_bridge_max_age = true;
	}

	return true;
}

static int
ubus_add_bridge(struct ubus_context *ctx, struct ubus_object *obj,
		struct ubus_request_data *req, const char *method,
		struct blob_attr *msg)
{
	if (stopping || !ubus_set_bridge_config(msg, 0))
		return UBUS_STATUS_INVALID_ARGUMENT;

	return 0;
}

enum bridge_state_attr {
	BRIDGE_STATE_NAME,
	BRIDGE_STATE_ENABLED,
	__BRIDGE_STATE_MAX
};

static const struct blobmsg_policy bridge_state_policy[__BRIDGE_STATE_MAX] = {
	[BRIDGE_STATE_NAME] = { "name", BLOBMSG_TYPE_STRING },
	[BRIDGE_STATE_ENABLED] = { "enabled", BLOBMSG_TYPE_BOOL },
};

static int
ubus_bridge_state(struct ubus_context *ctx, struct ubus_object *obj,
		  struct ubus_request_data *req, const char *method,
		  struct blob_attr *msg)
{
	struct blob_attr *tb[__BRIDGE_STATE_MAX];
	struct bridge_config *cfg;
	const char *bridge_name;
	struct worker_event ev = {};

	/* Synchronous ubus calls can dispatch requests during shutdown. */
	if (stopping)
		return UBUS_STATUS_NOT_FOUND;

	blobmsg_parse(bridge_state_policy, __BRIDGE_STATE_MAX, tb,
		      blobmsg_data(msg), blobmsg_len(msg));

	if (!tb[BRIDGE_STATE_NAME] || !tb[BRIDGE_STATE_ENABLED])
		return UBUS_STATUS_INVALID_ARGUMENT;

	bridge_name = blobmsg_get_string(tb[BRIDGE_STATE_NAME]);
	ev.bridge_idx = if_nametoindex(bridge_name);
	if (!ev.bridge_idx)
		return UBUS_STATUS_NOT_FOUND;

	if (blobmsg_get_bool(tb[BRIDGE_STATE_ENABLED])) {
		cfg = bridge_config_get(bridge_name, false);
		if (!cfg)
			return UBUS_STATUS_NOT_FOUND;

		if (cfg->netifd_id && !cfg->netifd_ifindex)
			cfg->netifd_ifindex = ev.bridge_idx;

		ev.type = WORKER_EV_BRIDGE_ADD;
		ev.bridge_config = cfg->config;
		ev.bridge_priority = cfg->priority;
	} else {
		ev.type = WORKER_EV_BRIDGE_REMOVE;
	}

	worker_queue_event(&ev);

	return 0;
}

static const struct ubus_method ustp_methods[] = {
	UBUS_METHOD("add_bridge", ubus_add_bridge, bridge_config_policy),
	UBUS_METHOD("bridge_state", ubus_bridge_state, bridge_state_policy),
};

static struct ubus_object_type ustp_object_type =
	UBUS_OBJECT_TYPE("ustp", ustp_methods);

static struct ubus_object ustp_object = {
	.name = "ustp",
	.type = &ustp_object_type,
	.methods = ustp_methods,
	.n_methods = ARRAY_SIZE(ustp_methods),
};

static int
netifd_device_cb(struct ubus_context *ctx, struct ubus_object *obj,
		 struct ubus_request_data *req, const char *method,
		 struct blob_attr *msg)
{
	if (stopping || strcmp(method, "stp_init") != 0)
		return 0;

	ubus_set_bridge_config(msg, netifd_id);

	return 0;
}

static struct ubus_auto_conn conn;
static struct ubus_subscriber netifd_sub;

static void netifd_sub_cb(struct uloop_timeout *t)
{
	uint32_t id;

	if (ubus_lookup_id(&conn.ctx, "network.device", &id) != 0 ||
	    ubus_subscribe(&conn.ctx, &netifd_sub, id) != 0) {
		uloop_timeout_set(t, 1000);
		return;
	}

	netifd_id = id;
	blob_buf_init(&b, 0);
	ubus_invoke(&conn.ctx, id, "stp_init", b.head, NULL, NULL, 1000);
}

static struct uloop_timeout netifd_sub_timer = {
	.cb = netifd_sub_cb,
};

static void
netifd_device_remove_cb(struct ubus_context *ctx,
			struct ubus_subscriber *obj, uint32_t id)
{
	netifd_id = 0;
	uloop_timeout_set(&netifd_sub_timer, 1000);
}

static struct ubus_subscriber netifd_sub = {
	.cb = netifd_device_cb,
	.remove_cb = netifd_device_remove_cb,
};

static void
ubus_connect_handler(struct ubus_context *ctx)
{
	netifd_id = 0;
	ubus_add_object(ctx, &ustp_object);
	ubus_register_subscriber(ctx, &netifd_sub);
	uloop_timeout_set(&netifd_sub_timer, 1);
}

void ustp_ubus_init(void)
{
	conn.cb = ubus_connect_handler;
	ubus_auto_connect(&conn);
}

bool ustp_ubus_prepare_handoff(const char *name, int ifindex)
{
	struct bridge_config *cfg = bridge_config_get(name, false);

	if (!netifd_id || !cfg || cfg->netifd_id != netifd_id ||
	    cfg->netifd_ifindex != ifindex)
		return false;

	handoff_pending = true;
	return true;
}

/* A synchronous stp_init after unregistering ustp makes bridge-stp fail.
 * The kernel can then revert to STP during a restart. Allow procd to
 * start the replacement first, but still return control on a real stop. */
#define HANDOFF_MS 3000

struct handoff_watch {
	struct ubus_event_handler events;
	uint32_t netifd;
	bool replaced;
};

static void object_added(struct ubus_context *ctx, struct ubus_event_handler *ev,
			 const char *type, struct blob_attr *msg)
{
	static const struct blobmsg_policy policy = { "path", BLOBMSG_TYPE_STRING };
	struct blob_attr *path;
	struct handoff_watch *watch = container_of(ev, struct handoff_watch, events);

	blobmsg_parse(&policy, 1, &path, blob_data(msg), blob_len(msg));
	if (path && !strcmp(blobmsg_get_string(path), ustp_object.name))
		watch->replaced = true;
}

static void fallback(struct ubus_context *ctx, struct handoff_watch *watch)
{
	uint32_t id;

	/* Recheck both objects in case a registration raced with the timeout. */
	if (ubus_lookup_id(ctx, "network.device", &id) || id != watch->netifd ||
	    ubus_lookup_id(ctx, ustp_object.name, &id) != UBUS_STATUS_NOT_FOUND ||
	    watch->replaced)
		return;

	blob_buf_init(&b, 0);
	ubus_invoke(ctx, watch->netifd, "stp_init", b.head, NULL, NULL, 1000);
}

static int64_t monotonic_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void wait_for_replacement(struct ubus_context *ctx, struct handoff_watch *watch)
{
	struct pollfd pfd = { .fd = ctx->sock.fd, .events = POLLIN };
	int64_t end = monotonic_ms() + HANDOFF_MS;

	/* The worker has joined. Only this process uses the old bus socket. */
	setsid();
	prctl(PR_SET_NAME, "stp-handoff");
	alarm(6);
	for (int fd = 0; fd < 3; fd++)
		if (fd != pfd.fd)
			close(fd);
#ifdef SYS_close_range
	if (pfd.fd > 3)
		syscall(SYS_close_range, 3, pfd.fd - 1, 0);
	syscall(SYS_close_range, pfd.fd + 1, ~0U, 0);
#endif
	while (!watch->replaced) {
		int64_t left = end - monotonic_ms();
		int rc;

		if (left <= 0) {
			fallback(ctx, watch);
			break;
		}
		rc = poll(&pfd, 1, left);
		if (rc < 0 && errno == EINTR)
			continue;
		if (rc < 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)))
			break;
		if (rc > 0)
			ubus_handle_event(ctx);
	}
	_exit(0);
}

void ustp_ubus_exit(void)
{
	struct handoff_watch watch = { .events.cb = object_added, .netifd = netifd_id };
	struct ubus_context *ctx = &conn.ctx;
	bool handoff = handoff_pending && ustp_object.id;
	bool subscribed;

	stopping = true;

	uloop_timeout_cancel(&netifd_sub_timer);
	if (!ctx->sock.registered) {
		ubus_auto_shutdown(&conn);
		return;
	}

	uloop_fd_delete(&ctx->sock);
	/* Subscribe before releasing the name, including for rapid restarts. */
	subscribed = handoff && !ubus_register_event_handler(ctx, &watch.events,
							     "ubus.object.add");
	if (netifd_sub.obj.id)
		ubus_unregister_subscriber(ctx, &netifd_sub);
	if (ustp_object.id && !ubus_remove_object(ctx, &ustp_object) && handoff) {
		pid_t pid = subscribed ? fork() : -1;

		if (!pid)
			wait_for_replacement(ctx, &watch);
		else if (pid < 0) {
			ERROR("Cannot watch for replacement, returning control to netifd");
			fallback(ctx, &watch);
		}
	}
	ubus_auto_shutdown(&conn);
}
