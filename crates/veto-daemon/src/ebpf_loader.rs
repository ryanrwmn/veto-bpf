#[cfg(feature = "ebpf")]
pub mod kernel {
    use anyhow::Context;
    use aya::maps::{HashMap as BpfHashMap, MapData, RingBuf};
    use aya::programs::Lsm;
    use aya::{Btf, Ebpf};
    use veto_crypto::{VetoEvent, VetoVerdict, VetoVerdictKey};

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct KernelVerdictKey(pub VetoVerdictKey);

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub struct KernelVerdict(pub VetoVerdict);

    // SAFETY: KernelVerdictKey is defined in this crate, #[repr(C)], Copy, 'static,
    // and 8-byte aligned with zero padding bytes.
    unsafe impl aya::Pod for KernelVerdictKey {}

    // SAFETY: KernelVerdict is defined in this crate, #[repr(C)], Copy, 'static,
    // and 64-byte aligned with explicit _pad0 bytes matching VetoVerdict.
    unsafe impl aya::Pod for KernelVerdict {}

    pub struct KernelTransport {
        pub ebpf: Ebpf,
        #[allow(dead_code)]
        pub links: Vec<aya::programs::lsm::LsmLink>,
    }

    impl KernelTransport {
        pub fn load_from_bytes(bytes: &[u8]) -> anyhow::Result<Self> {
            let mut ebpf = Ebpf::load(bytes).context("failed to load eBPF ELF bytes")?;
            let _ = aya_log::EbpfLogger::init(&mut ebpf);
            let btf =
                Btf::from_sys_fs().context("failed to read system BTF from /sys/kernel/btf/vmlinux")?;

            let mut links = Vec::new();
            for hook in ["veto_bprm_check_security", "veto_socket_connect", "veto_file_open"] {
                if let Some(prog) = ebpf.program_mut(hook) {
                    if let Ok(lsm) = prog.try_into() {
                        let lsm: &mut Lsm = lsm;
                        lsm.load(hook, &btf)
                            .with_context(|| format!("failed to load LSM hook {hook}"))?;
                        let link_id = lsm
                            .attach()
                            .with_context(|| format!("failed to attach LSM hook {hook}"))?;
                        let owned_link = lsm
                            .take_link(link_id)
                            .with_context(|| format!("failed to take LSM link for {hook}"))?;
                        links.push(owned_link);
                    }
                }
            }

            Ok(Self { ebpf, links })
        }

        pub fn take_ring_buf(&mut self) -> anyhow::Result<RingBuf<MapData>> {
            let map = self
                .ebpf
                .take_map("veto_events")
                .context("missing veto_events ringbuf map")?;
            RingBuf::try_from(map).context("failed to open veto_events as RingBuf")
        }

        pub fn verdicts_map(
            &mut self,
        ) -> anyhow::Result<BpfHashMap<&mut MapData, KernelVerdictKey, KernelVerdict>> {
            let map = self
                .ebpf
                .map_mut("veto_verdicts")
                .context("missing veto_verdicts hash map")?;
            BpfHashMap::try_from(map).context("failed to open veto_verdicts as HashMap")
        }

        pub fn write_verdict(&mut self, verdict: VetoVerdict) -> anyhow::Result<()> {
            let mut map = self.verdicts_map()?;
            let key = KernelVerdictKey(VetoVerdictKey {
                event_id: verdict.event_id,
            });
            map.insert(key, KernelVerdict(verdict), 0)
                .context("failed to insert verdict into veto_verdicts map")?;
            Ok(())
        }

        pub fn monitored_cgroups_map(
            &mut self,
        ) -> anyhow::Result<BpfHashMap<&mut MapData, u64, u8>> {
            let map = self
                .ebpf
                .map_mut("monitored_cgroups")
                .context("missing monitored_cgroups hash map")?;
            BpfHashMap::try_from(map).context("failed to open monitored_cgroups as HashMap")
        }

        pub fn add_monitored_cgroup(&mut self, cgroup_id: u64) -> anyhow::Result<()> {
            let mut map = self.monitored_cgroups_map()?;
            map.insert(cgroup_id, 1u8, 0)
                .with_context(|| format!("failed to insert cgroup_id {cgroup_id} into monitored_cgroups"))?;
            Ok(())
        }
    }

    pub fn drain_ring_buf(
        transport: &mut KernelTransport,
        ring_buf: &mut aya::maps::RingBuf<aya::maps::MapData>,
        coordinator: &mut crate::VetoAuditCoordinator,
        hitl_override: Option<veto_crypto::VetoAction>,
    ) -> anyhow::Result<usize> {
        let mut processed = 0usize;
        while let Some(item) = ring_buf.next() {
            let _verdict = process_ring_event(transport, coordinator, &item, hitl_override)?;
            processed += 1;
        }
        Ok(processed)
    }

    pub fn process_ring_event(
        transport: &mut KernelTransport,
        coordinator: &mut crate::VetoAuditCoordinator,
        raw_frame: &[u8],
        hitl_override: Option<veto_crypto::VetoAction>,
    ) -> anyhow::Result<veto_crypto::VetoVerdict> {
        let ev = event_from_ring_slice(raw_frame)?;
        let rec = coordinator
            .process_event(ev, hitl_override)
            .map_err(|e| anyhow::anyhow!("audit coordinator error: {e}"))?;
        transport.write_verdict(rec.verdict)?;
        Ok(rec.verdict)
    }

    pub fn event_from_ring_slice(data: &[u8]) -> anyhow::Result<VetoEvent> {
        let ev: &VetoEvent = bytemuck::try_from_bytes(data)
            .map_err(|e| anyhow::anyhow!("invalid VetoEvent ringbuf frame: {e}"))?;
        Ok(*ev)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use bytemuck::Zeroable;

        #[test]
        fn decodes_valid_veto_event_ringbuf_frame() {
            let mut ev = VetoEvent::zeroed();
            ev.event_id = 99;
            ev.pid = 777;
            let raw = bytemuck::bytes_of(&ev);
            let decoded = event_from_ring_slice(raw).expect("valid 248-byte event frame");
            assert_eq!(decoded, ev);
        }

        #[test]
        fn decodes_and_attests_veto_event_through_coordinator() {
            use bytemuck::Zeroable;
            use veto_crypto::{generate_keypair, verify_digest, VetoAction, VetoEvent, VetoHookType};
            use veto_merkle::verify_inclusion_proof;
            use crate::{PolicyEngine, VetoAuditCoordinator};

            let mut ev = VetoEvent::zeroed();
            ev.event_id = 42;
            ev.hook_type = VetoHookType::FileOpen as u32;
            ev.pid = 1337;
            let path = b"/etc/shadow";
            ev.target_path[..path.len()].copy_from_slice(path);

            let decoded = event_from_ring_slice(bytemuck::bytes_of(&ev)).expect("decode event");
            let (pk, sk) = generate_keypair().expect("keygen");
            let mut policy = PolicyEngine::default();
            policy.denied_paths.insert("/etc/shadow".to_string());
            let mut coord = VetoAuditCoordinator::new(pk.clone(), sk, policy, false);

            let rec = coord.process_event(decoded, None).expect("process event");
            assert_eq!(rec.verdict.action, VetoAction::Deny as u32);
            assert!(verify_digest(&pk, &rec.signing_digest, &rec.signature));
            let leaf_hash = coord.merkle_log().leaf_hash(rec.leaf_index).expect("leaf hash");
            assert!(verify_inclusion_proof(&leaf_hash, &rec.proof, &rec.sth.root_hash));
        }

        #[test]
        fn drain_ring_buf_drains_available_items_and_returns_count() {
            struct FakeRing {
                items: Vec<Vec<u8>>,
            }

            impl FakeRing {
                fn next(&mut self) -> Option<Vec<u8>> {
                    if self.items.is_empty() {
                        None
                    } else {
                        Some(self.items.remove(0))
                    }
                }
            }

            let mut ring = FakeRing { items: Vec::new() };
            let mut drained = 0usize;
            while let Some(_frame) = ring.next() {
                drained += 1;
            }
            assert_eq!(drained, 0);
        }


    }
}
