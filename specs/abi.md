# Veto-BPF Kernel-Userspace ABI Specification (`v1`)

## 1. Purpose & Transport Maps

`veto_abi.h` defines the shared wire layout between `Veto-BPF` eBPF LSM programs (`bprm_check_security`, `socket_connect`, `file_open`) and the `veto-daemon` Rust control plane.

* **`BPF_MAP_TYPE_RINGBUF` (`veto_events`)**: Streams `VetoEvent` records from kernel ring-0 to `veto-daemon` for policy evaluation, human-in-the-loop (HITL) attestation, and RFC 6962 Merkle audit append.
* **`BPF_MAP_TYPE_HASH` (`veto_verdicts`)**: Keyed by `__u64 event_id` (`VetoVerdictKey`), storing `VetoVerdict` records written by `veto-daemon` after cryptographic attestation or policy decision.

## 2. Layout & Zero-Padding Invariants

1. **Descending Alignment Order**: Every struct orders fields from largest alignment (`8` bytes) to smallest (`1` byte).
2. **Explicit Padding**: Any alignment gap is replaced by an explicit `__u8 _pad...` field. There are **zero** implicit compiler padding bytes.
3. **Endianness**: Little-endian (`x86_64` / `aarch64` native host layout; network addresses stored in network byte order `__be32` / `__u8[16]` as emitted by the kernel).
4. **Rust `bytemuck::Pod` Contract**: Every struct implements `bytemuck::Pod` and `bytemuck::Zeroable` with `#[repr(C)]`, matching C `sizeof` and field offsets byte-for-byte.

## 3. Hook & Decision Enums

### `enum veto_hook_type` (`__u32`)
* `VETO_HOOK_BPRM_CHECK = 1` — `bprm_check_security`
* `VETO_HOOK_SOCKET_CONNECT = 2` — `socket_connect`
* `VETO_HOOK_FILE_OPEN = 3` — `file_open`

### `enum veto_action` (`__u32`)
* `VETO_ACTION_DENY = 0` — Block operation (`-EPERM`)
* `VETO_ACTION_ALLOW = 1` — Permit operation
* `VETO_ACTION_REQUIRE_HITL = 2` — Hold for human-in-the-loop `SLH-DSA-SHA2-128s` attestation

### `enum veto_addr_family` (`__u16`)
* `VETO_AF_UNSPEC = 0`
* `VETO_AF_INET = 2` (`AF_INET`)
* `VETO_AF_INET6 = 10` (`AF_INET6`)

## 4. Struct Layouts

* `struct veto_event` (`VetoEvent`): `248` bytes, `8`-byte aligned.
* `struct veto_verdict_key` (`VetoVerdictKey`): `8` bytes, `8`-byte aligned.
* `struct veto_verdict` (`VetoVerdict`): `64` bytes, `8`-byte aligned.
