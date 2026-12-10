/* SPDX-License-Identifier: Apache-2.0 */
#ifndef __VETO_ABI_H__
#define __VETO_ABI_H__

#if defined(__BPF__) || defined(__KERNEL__)
#include <linux/types.h>
#else
#include <stdint.h>
typedef uint8_t  __u8;
typedef uint16_t __u16;
typedef uint32_t __u32;
typedef uint64_t __u64;
#endif

#define VETO_ABI_VERSION        1U
#define VETO_DIGEST_LEN         32U
#define VETO_ADDR_LEN           16U
#define VETO_COMM_LEN           16U
#define VETO_TARGET_PATH_LEN    128U

enum veto_hook_type {
    VETO_HOOK_BPRM_CHECK     = 1U,
    VETO_HOOK_SOCKET_CONNECT = 2U,
    VETO_HOOK_FILE_OPEN      = 3U,
};

enum veto_action {
    VETO_ACTION_DENY         = 0U,
    VETO_ACTION_ALLOW        = 1U,
    VETO_ACTION_REQUIRE_HITL = 2U,
};

enum veto_addr_family {
    VETO_AF_UNSPEC = 0U,
    VETO_AF_INET   = 2U,
    VETO_AF_INET6  = 10U,
};

/*
 * Total size: 248 bytes, alignment: 8 bytes, zero implicit padding.
 */
struct veto_event {
    __u64 event_id;
    __u64 timestamp_ns;
    __u64 cgroup_id;
    __u32 pid;
    __u32 tid;
    __u32 uid;
    __u32 gid;
    __u32 hook_type;
    __u32 open_flags;
    __u16 dst_port;
    __u16 addr_family;
    __u32 _pad0;
    __u8  payload_digest[VETO_DIGEST_LEN];
    __u8  dst_addr[VETO_ADDR_LEN];
    __u8  comm[VETO_COMM_LEN];
    __u8  target_path[VETO_TARGET_PATH_LEN];
} __attribute__((aligned(8)));

/*
 * Total size: 8 bytes, alignment: 8 bytes, zero implicit padding.
 */
struct veto_verdict_key {
    __u64 event_id;
} __attribute__((aligned(8)));

/*
 * Total size: 64 bytes, alignment: 8 bytes, zero implicit padding.
 */
struct veto_verdict {
    __u64 event_id;
    __u64 epoch;
    __u32 action;
    __u32 reason_code;
    __u8  attestation_digest[VETO_DIGEST_LEN];
    __u8  _pad0[8];
} __attribute__((aligned(8)));

#if !defined(__BPF__)
#include <assert.h>
#include <stdalign.h>
#include <stddef.h>

static_assert(sizeof(struct veto_event) == 248, "veto_event must be 248 bytes");
static_assert(alignof(struct veto_event) == 8, "veto_event must be 8-byte aligned");
static_assert(offsetof(struct veto_event, event_id) == 0, "bad offset: event_id");
static_assert(offsetof(struct veto_event, timestamp_ns) == 8, "bad offset: timestamp_ns");
static_assert(offsetof(struct veto_event, cgroup_id) == 16, "bad offset: cgroup_id");
static_assert(offsetof(struct veto_event, pid) == 24, "bad offset: pid");
static_assert(offsetof(struct veto_event, tid) == 28, "bad offset: tid");
static_assert(offsetof(struct veto_event, uid) == 32, "bad offset: uid");
static_assert(offsetof(struct veto_event, gid) == 36, "bad offset: gid");
static_assert(offsetof(struct veto_event, hook_type) == 40, "bad offset: hook_type");
static_assert(offsetof(struct veto_event, open_flags) == 44, "bad offset: open_flags");
static_assert(offsetof(struct veto_event, dst_port) == 48, "bad offset: dst_port");
static_assert(offsetof(struct veto_event, addr_family) == 50, "bad offset: addr_family");
static_assert(offsetof(struct veto_event, _pad0) == 52, "bad offset: _pad0");
static_assert(offsetof(struct veto_event, payload_digest) == 56, "bad offset: payload_digest");
static_assert(offsetof(struct veto_event, dst_addr) == 88, "bad offset: dst_addr");
static_assert(offsetof(struct veto_event, comm) == 104, "bad offset: comm");
static_assert(offsetof(struct veto_event, target_path) == 120, "bad offset: target_path");

static_assert(sizeof(struct veto_verdict_key) == 8, "veto_verdict_key must be 8 bytes");
static_assert(alignof(struct veto_verdict_key) == 8, "veto_verdict_key must be 8-byte aligned");

static_assert(sizeof(struct veto_verdict) == 64, "veto_verdict must be 64 bytes");
static_assert(alignof(struct veto_verdict) == 8, "veto_verdict must be 8-byte aligned");
static_assert(offsetof(struct veto_verdict, event_id) == 0, "bad offset: event_id");
static_assert(offsetof(struct veto_verdict, epoch) == 8, "bad offset: epoch");
static_assert(offsetof(struct veto_verdict, action) == 16, "bad offset: action");
static_assert(offsetof(struct veto_verdict, reason_code) == 20, "bad offset: reason_code");
static_assert(offsetof(struct veto_verdict, attestation_digest) == 24, "bad offset: attestation_digest");
static_assert(offsetof(struct veto_verdict, _pad0) == 56, "bad offset: _pad0");
#endif

#endif /* __VETO_ABI_H__ */
