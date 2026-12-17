# The CPU of the Windows VMs: a fixed model (Skylake-Client-v4), not the CPU of the host. On a host with performance
# and efficiency cores (Intel hybrid), -cpu host gave Windows the stop error WHEA_UNCORRECTABLE_ERROR (0x124) during
# Setup. The Hyper-V enlightenments make Windows faster under KVM.
"Skylake-Client-v4,hv_relaxed,hv_vapic,hv_spinlocks=0x1fff,hv_time,hv_vpindex,hv_synic,hv_stimer,hv_runtime,hv_frequencies"
