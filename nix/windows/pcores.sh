# The P-cores of a hybrid Intel CPU (sourced by install.sh and run.sh; plans/spikes/windows-vm.md): Windows in a VM on
# P-cores and E-cores stops with WHEA_UNCORRECTABLE_ERROR (0x124). The result is in the array pin (taskset), empty
# on a CPU that is not hybrid.
pin=()
if [ -r /sys/devices/cpu_core/cpus ]; then
  pin=(taskset -c "$(cat /sys/devices/cpu_core/cpus)")
elif [ -r /proc/cpuinfo ]; then
  # In the Nix sandbox there is no /sys. On a hybrid Intel CPU only the P-cores have two threads: the CPUs of the
  # cores with two threads, but only when other cores have one thread.
  cores=$(awk -F': ' '
    /^processor/ { p = $2 }
    /^physical id/ { ph = $2 }
    /^core id/ { k = ph "-" $2; n[k]++; cpus[k] = cpus[k] "," p }
    END {
      for (k in n) if (n[k] == 1) single = 1
      if (single) for (k in n) if (n[k] > 1) out = out cpus[k]
      print substr(out, 2)
    }' /proc/cpuinfo)
  if [ -n "$cores" ]; then pin=(taskset -c "$cores"); fi
fi
echo "the CPUs of the VM: ${pin[*]:-all (no hybrid CPU found)}"
