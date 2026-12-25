package trap

import (
	"strings"
	"testing"
)

// Whoever compares two answers about the machine must not find a difference.
func TestMachineTellsOneStory(t *testing.T) {
	r := newRig(t, 1<<22)
	root, user := r.srv.newShell("192.0.2.1", "root"), r.srv.newShell("192.0.2.1", "deploy")
	for _, c := range []struct {
		sh         *shell
		line, want string
	}{
		{user, "systemd-detect-virt", "amazon\n"},
		{user, "systemd-detect-virt -c", "none\n"},
		{user, "systemd-detect-virt -c || echo no", "none\nno\n"},
		{user, "systemd-detect-virt -q && echo yes", "yes\n"},
		{user, "systemd-detect-virt --quiet && echo yes", "yes\n"},
		{user, "systemd-detect-virt -cq || echo no", "no\n"},
		{user, "systemd-detect-virt --container", "none\n"},
		{user, "cat /sys/class/dmi/id/sys_vendor /sys/class/dmi/id/product_name", "Amazon EC2\nt3.medium\n"},
		{root, "dmidecode -s system-product-name", "t3.medium\n"},
		{root, "dmidecode -s system-manufacturer", "Amazon EC2\n"},
		{root, "dmidecode -t system | grep Product", "\tProduct Name: t3.medium\n"},
		{root, "dmidecode -t1 | grep -c Information", "1\n"},
		{root, "dmidecode -s nonsense", "Invalid string keyword: nonsense\n"},
		{user, "dmesg", "dmesg: read kernel buffer failed: Operation not permitted\n"},
		{root, "dmesg | grep -c 'Hypervisor detected: KVM'", "1\n"},
		{user, "nproc; grep -c ^processor /proc/cpuinfo; grep -c hypervisor /proc/cpuinfo", "2\n2\n2\n"},
		{user, "which lscpu; command -v dmidecode; command -v nonsense", "/usr/bin/lscpu\n/usr/sbin/dmidecode\n"},
	} {
		if got, _ := c.sh.run(c.line); got != c.want {
			t.Errorf("%s: %q, want %q", c.line, got, c.want)
		}
	}
	run := func(line string) string { out, _ := root.run(line); return out }
	if v := strings.TrimSpace(run("cat /proc/version")); !strings.Contains(run("dmesg"), v) || !strings.Contains(v, strings.TrimSpace(run("uname -r"))) {
		t.Error("the kernel differs:", v)
	}
	for _, line := range []string{"lscpu", "dmidecode", "dmesg", "cat /proc/cpuinfo"} {
		if !strings.Contains(run(line), cpuModel) {
			t.Error(line, "names another processor")
		}
	}
	if !strings.Contains(run("dmesg -T"), "] "+kernel) || strings.Contains(run("dmesg -T"), "0.000000") {
		t.Error(run("dmesg -T"))
	}
	if out, _ := user.run("dmidecode"); !strings.Contains(out, "Permission denied") || strings.Contains(out, "t3.medium") {
		t.Error(out)
	}
}
