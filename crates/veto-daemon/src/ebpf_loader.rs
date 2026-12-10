#[cfg(feature = "ebpf")]
pub mod kernel {
    use anyhow::Context;
    use aya::maps::{HashMap as BpfHashMap, RingBuf};
    use aya::programs::Lsm;
    use aya::{Bpf, Btf};
    use veto_crypto::{VetoEvent, VetoVerdict, VetoVerdictKey};

    pub struct KernelTransport {
        pub bpf: Bpf,
    }

    impl KernelTransport {
        pub fn load_from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
            let mut bpf = Bpf::load(bytes).context("failed to load eBPF ELF bytes")?;
            let btf = Btf::from_sys_fs_btf().context("failed to read system BTF from /sys/kernel/btf/vmlinux")?;

            for hook in ["veto_bprm_check_security", "veto_socket_connect", "veto_file_open"] {
                if let Some(prog) = bpf.program_mut(hook) {
                    if let Ok(lsm) = prog.try_into() {
                        let lsm: &mut Lsm = lsm;
                        lsm.load(hook, &btf)
                            .with_context(|| format!("failed to load LSM hook {hook}"))?;
                        lsm.attach()
                            .with_context(|| format!("failed to attach LSM hook {hook}"))?;
                    }
                }
            }

            Ok(Self { bpf })
        }

        pub fn take_ring_buf(&mut self) -> anyhow::Result<RingBuf<aya::maps::MapData>> {
            let map = self
                .bpf
                .take_map("veto_events")
                .context("missing veto_events ringbuf map")?;
            RingBuf::try_from(map).context("failed to open veto_events as RingBuf")
        }

        pub fn verdicts_map(
            &mut self,
        ) -> anyhow::Result<BpfHashMap<aya::maps::MapData, VetoVerdictKey, VetoVerdict>> {
            let map = self
                .bpf
                .map_mut("veto_verdicts")
                .context("missing veto_verdicts hash map")?;
            BpfHashMap::try_from(map).context("failed to open veto_verdicts as HashMap")
        }
    }

    pub fn event_from_ring_slice(data: &[u8]) -> anyhow::Result<VetoEvent> {
        let ev: &VetoEvent = bytemuck::try_from_bytes(data)
            .map_err(|e| anyhow::anyhow!("invalid VetoEvent ringbuf frame: {e}"))?;
        Ok(*ev)
    }
}
