# Orderly restart regression

Use a disposable x86-64 OpenWrt guest with no external interfaces. This
test runs as PID 1 and replaces the network configuration inside the guest.
It needs ubusd, netifd, the matching dummy module and the bridge helper.
The test controls the gap between SIGTERM and startup directly.

1. Unpack an OpenWrt x86-64 root filesystem (tested on 25.12.5) into an
   empty directory. Install the matching dummy.ko in the kernel module
   directory. Install ustpd and scripts/bridge-stp in sbin, both mode 0755.
2. Build observe.c with the target SDK and install the executable as
   /observe. Install lab-init as /lab-init, mode 0755.
3. Build an ext4 image and boot with the matching kernel. For example,
   with the unpacked filesystem in rootfs and the kernel in kernel.bin

```sh
mkfs.ext4 -q -F -d rootfs guest.ext4 96M
qemu-system-x86_64 -M pc -cpu max -m 256M -nographic -nodefaults \
  -nic none -monitor none -serial stdio -no-reboot -kernel kernel.bin \
  -drive file=guest.ext4,format=raw,if=ide,snapshot=on \
  -append 'console=ttyS0,115200 root=/dev/sda rw rootwait init=/lab-init panic=1'
```

Require VM_SUCCESS on the console. The unpatched daemon at 1be05eb
left the guest in kernel STP with a disabled port at the first gap
(stp=1 port=0). During a short restart expect userspace STP and the
previous port state. The rapid restart case crosses the first deadline
while the second handoff is pending. No version 0 BPDU should be sent
during these restarts. A permanent stop must allow kernel STP and a
version 0 BPDU. Starting again must restore RSTP.

The dummy link has no peer. This test does not measure switch migration,
loop protection during the grace period or continuous data forwarding.
