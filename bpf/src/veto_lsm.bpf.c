/* SPDX-License-Identifier: Apache-2.0 */
#ifndef __BPF__
#define __BPF__
#endif
#define _STDINT_H 1
#define _BITS_STDINT_INTN_H 1
#define _BITS_STDINT_UINTN_H 1

#include "../include/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "../include/veto_abi.h"

#ifndef EPERM
#define EPERM 1
#endif
#ifndef AF_INET
#define AF_INET 2
#endif
#ifndef AF_INET6
#define AF_INET6 10
#endif

char LICENSE[] SEC("license") = "Apache-2.0";

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
} veto_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, struct veto_verdict_key);
    __type(value, struct veto_verdict);
} veto_verdicts SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u64);
    __type(value, __u8);
} monitored_cgroups SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} event_counter SEC(".maps");

static __always_inline int is_monitored_cgroup(__u64 cgroup_id) {
    __u8 *flag = bpf_map_lookup_elem(&monitored_cgroups, &cgroup_id);
    return flag != NULL && *flag != 0;
}

static __always_inline __u64 next_event_id(void) {
    __u32 idx = 0;
    __u64 *counter = bpf_map_lookup_elem(&event_counter, &idx);
    if (!counter) {
        return bpf_ktime_get_ns();
    }
    return __sync_fetch_and_add(counter, 1ULL) + 1ULL;
}

static __always_inline void init_base_event(struct veto_event *ev, __u32 hook_type, __u64 cgid) {
    __builtin_memset(ev, 0, sizeof(*ev));
    __u64 pid_tgid = bpf_get_current_pid_tgid();
    __u64 uid_gid = bpf_get_current_uid_gid();

    ev->event_id = next_event_id();
    ev->timestamp_ns = bpf_ktime_get_ns();
    ev->cgroup_id = cgid;
    ev->pid = (__u32)(pid_tgid >> 32);
    ev->tid = (__u32)pid_tgid;
    ev->uid = (__u32)uid_gid;
    ev->gid = (__u32)(uid_gid >> 32);
    ev->hook_type = hook_type;
    bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
}

static __always_inline int submit_and_evaluate(struct veto_event *ev) {
    struct veto_event *ring_slot = bpf_ringbuf_reserve(&veto_events, sizeof(*ev), 0);
    if (ring_slot) {
        __builtin_memcpy(ring_slot, ev, sizeof(*ev));
        bpf_ringbuf_submit(ring_slot, 0);
    }

    struct veto_verdict_key key = { .event_id = ev->event_id };
    struct veto_verdict *verdict = bpf_map_lookup_elem(&veto_verdicts, &key);
    if (!verdict) {
        return 0;
    }

    if (verdict->action == VETO_ACTION_DENY) {
        return -EPERM;
    }

    return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(veto_bprm_check_security, struct linux_binprm *bprm) {
    (void)ctx;
    __u64 cgid = bpf_get_current_cgroup_id();
    if (!is_monitored_cgroup(cgid)) {
        return 0;
    }

    struct veto_event ev;
    init_base_event(&ev, VETO_HOOK_BPRM_CHECK, cgid);

    const char *fname = BPF_CORE_READ(bprm, filename);
    if (fname) {
        bpf_core_read_str(&ev.target_path, sizeof(ev.target_path), fname);
    }

    return submit_and_evaluate(&ev);
}

SEC("lsm/socket_connect")
int BPF_PROG(veto_socket_connect, struct socket *sock, struct sockaddr *address, int addrlen) {
    (void)ctx;
    (void)sock;
    __u64 cgid = bpf_get_current_cgroup_id();
    if (!is_monitored_cgroup(cgid)) {
        return 0;
    }

    struct veto_event ev;
    init_base_event(&ev, VETO_HOOK_SOCKET_CONNECT, cgid);

    if (!address || addrlen < (int)sizeof(__u16)) {
        return submit_and_evaluate(&ev);
    }

    __u16 family = 0;
    if (bpf_core_read(&family, sizeof(family), &address->sa_family) == 0) {
        ev.addr_family = family;
        if (family == AF_INET && addrlen >= (int)sizeof(struct sockaddr_in)) {
            struct sockaddr_in *sin = (struct sockaddr_in *)address;
            ev.dst_port = bpf_ntohs(BPF_CORE_READ(sin, sin_port));
            bpf_core_read(&ev.dst_addr[0], sizeof(__u32), &sin->sin_addr.s_addr);
        } else if (family == AF_INET6 && addrlen >= (int)sizeof(struct sockaddr_in6)) {
            struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)address;
            ev.dst_port = bpf_ntohs(BPF_CORE_READ(sin6, sin6_port));
            bpf_core_read(&ev.dst_addr[0], sizeof(ev.dst_addr), &sin6->sin6_addr);
        }
    }

    return submit_and_evaluate(&ev);
}

SEC("lsm.s/file_open")
int BPF_PROG(veto_file_open, struct file *file) {
    (void)ctx;
    __u64 cgid = bpf_get_current_cgroup_id();
    if (!is_monitored_cgroup(cgid)) {
        return 0;
    }

    struct veto_event ev;
    init_base_event(&ev, VETO_HOOK_FILE_OPEN, cgid);

    if (file) {
        ev.open_flags = BPF_CORE_READ(file, f_flags);
        if (bpf_d_path(&file->f_path, (char *)ev.target_path, sizeof(ev.target_path)) < 0) {
            const unsigned char *dname = BPF_CORE_READ(file, f_path.dentry, d_name.name);
            if (dname) {
                bpf_core_read_str(&ev.target_path, sizeof(ev.target_path), dname);
            }
        }
    }

    return submit_and_evaluate(&ev);
}
