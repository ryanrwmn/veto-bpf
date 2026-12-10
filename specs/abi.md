# Veto-BPF Kernel-Userspace ABI Specification (`v1`)

## 1. Purpose & Transport Maps

`veto_abi.h` defines the shared wire layout between `Veto-BPF` eBPF LSM programs (`bprm_check_security`, `socket_connect`, `file_open`) and the `veto-daemon` Rust control plane.

* **`BPF_MAP_TYPE_RINGBUF` (`veto_events`)**: Streams `VetoEvent` records from kernel ring-0 to `veto-daemon` for policy evaluation, human-in-the-loop (HITL) attestation, and RFC 6962 Merkle audit append.
* **`BPF_MAP_TYPE_HASH` (`veto_verdicts`)**: Keyed by `__u64 event_id` (`VetoVerdictKey`), storing `VetoVerdict` records written by `veto-daemon` after cryptographic attestation or policy decision, read synchronously or via completion/poll coordination by the LSM hook.

## 2. Layout & Zero-Padding Invariants

1. **Descending Alignment Order**: Every struct orders fields from largest alignment (`8` bytes) to smallest (`1` byte).
2. **Explicit Padding**: Any alignment gap is replaced by an explicit `__u8 _pad...` field. There are **zero** implicit compiler padding bytes.
3. **Endianness**: Little-endian (`x86_64` / `aarch64` native host layout; network addresses stored in network byte order `__be32` / `__u8[16]` as emitted by the kernel).
4. **Rust `bytemuck::Pod` Contract**: Every struct implements `bytemuck::Pod` and `bytemuck::Zeroable` with `#[repr(C)]`, matching C `sizeof` and field offsets byte-for-byte.

## 3. Hook & Decision Enums

### `enum veto_hook_type` (`__u32`)
* `VETO_HOOK_BPRM_CHECK = 1` — `bprm_check_security` (process execution / binary launch)
* `VETO_HOOK_SOCKET_CONNECT = 2` — `socket_connect` (outbound network connection)
* `VETO_HOOK_FILE_OPEN = 3` — `file_open` (filesystem open)

### `enum veto_action` (`__u32`)
* `VETO_ACTION_DENY = 0` — Block operation (`-EPERM` / `-EACCES`)
* `VETO_ACTION_ALLOW = 1` — Permit operation
* `VETO_ACTION_REQUIRE_HITL = 2` — Hold for human-in-the-loop `SLH-DSA-SHA2-128s` attestation

### `enum veto_addr_family` (`__u16`)
* `VETO_AF_UNSPEC = 0`
* `VETO_AF_INET = 2` (`AF_INET`)
* `VETO_AF_INET6 = 10` (`AF_INET6`)

## 4. `struct veto_event` (`VetoEvent` — 248 bytes, align 8)

| Offset | Size | C Field | Rust Field | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `8` | `__u64 event_id` | `pub event_id: u64` | Monotonic unique event identifier |
| `8` | `8` | `__u64 timestamp_ns` | `pub timestamp_ns: u64` | `bpf_ktime_get_ns()` |
| `16` | `8` | `__u64 cgroup_id` | `pub cgroup_id: u64` | `bpf_get_current_cgroup_id()` |
| `24` | `4` | `__u32 pid` | `pub pid: u32` | Thread group ID (`tgid >> 32` / `pid_nr_ns`) |
| `28` | `4` | `__u32 tid` | `pub tid: u32` | Kernel task PID (`pid`) |
| `32` | `4` | `__u32 uid` | `pub uid: u32` | Real/effective UID (`bpf_get_current_uid_gid()`) |
| `36` | `4` | `__u32 gid` | `pub gid: u32` | GID |
| `40` | `4` | `__u32 hook_type` | `pub hook_type: u32` | `enum veto_hook_type` |
| `44` | `4` | `__u32 open_flags` | `pub open_flags: u32` | File open flags (`O_*`) or `0` |
| `48` | `2` | `__u16 dst_port` | `pub dst_port: u16` | Destination port (host order) or `0` |
| `50` | `2` | `__u16 addr_family` | `pub addr_family: u16` | `enum veto_addr_family` |
| `52` | `4` | `__u32 _pad0` | `pub _pad0: u32` | Explicit alignment pad to 8-byte boundary |
| `56` | `32` | `__u8 payload_digest[32]` | `pub payload_digest: [u8; 32]` | Canonical SHA-256 digest of target/args/endpoint |
| `88` | `16` | `__u8 dst_addr[16]` | `pub dst_addr: [u8; 16]` | IPv4 in first 4 bytes or full IPv6 (16 bytes) |
| `104` | `16` | `__u8 comm[16]` | `pub comm: [u8; 16]` | Task `comm` (`TASK_COMM_LEN`) |
| `120` | `128` | `__u8 target_path[128]` | `pub target_path: [u8; 128]` | NUL-terminated path / target summary |

Total size: `120 + 128 = 248` bytes (`248 % 8 == 0`).

## 5. `struct veto_verdict_key` (`VetoVerdictKey` — 8 bytes, align 8)

| Offset | Size | C Field | Rust Field | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `8` | `__u64 event_id` | `pub event_id: u64` | Matches `VetoEvent.event_id` |

Total size: `8` bytes (`8 % 8 == 0`).

## 6. `struct veto_verdict` (`VetoVerdict` — 64 bytes, align 8)

| Offset | Size | C Field | Rust Field | Notes |
| :--- | :--- | :--- | :--- | :--- |
| `0` | `8` | `__u64 event_id` | `pub event_id: u64` | Correlated event ID |
| `8` | `8` | `__u64 epoch` | `pub epoch: u64` | Policy/attestation epoch |
| `16` | `4` | `__u32 action` | `pub action: u32` | `enum veto_action` (`0` deny, `1` allow) |
| `20` | `4` | `__u32 reason_code` | `pub reason_code: u32` | Policy or verification status code |
| `24` | `32` | `__u8 attestation_digest[32]` | `pub attestation_digest: [u8; 32]` | SHA-256 digest over `(event_id, payload_digest, action, epoch)` / signature proof |
| `56` | `8` | `__u8 _pad0[8]` | `pub _pad0: [u8; 8]` | Explicit tail alignment pad to 64 bytes |

Total size: `56 + 8 = 64` bytes (`64 % 8 == 0`).
