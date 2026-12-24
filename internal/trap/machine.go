package trap

import (
	"fmt"
	"slices"
	"strings"
	"time"
)

// The fake server is a small virtual machine at Amazon: the clues speak of AWS, and its
// processor, memory and network card are those of a t3.medium. It says so to whoever asks,
// because most real servers are virtual, and one that hides it is what looks odd.
const (
	kernel    = "Linux version 6.8.0-51-generic (buildd@lcy02-amd64-103) (x86_64-linux-gnu-gcc-13) #52-Ubuntu SMP PREEMPT_DYNAMIC"
	cpuModel  = "Intel(R) Xeon(R) Platinum 8259CL CPU @ 2.50GHz"
	cpuFlags  = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology nonstop_tsc cpuid tsc_known_freq pni pclmulqdq ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt tsc_deadline_timer aes xsave avx f16c rdrand hypervisor lahf_lm abm 3dnowprefetch pti fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid mpx avx512f avx512dq rdseed adx smap clflushopt clwb avx512cd avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves ida arat pku ospke"
	machineID = "ec2a6b1e-93d4-5c07-8f1b-2d6e40b97a35"
	upFor     = 9*24*time.Hour + 3*time.Hour + 12*time.Minute // the same as uptime says
)

func cpuinfo() string {
	b := &strings.Builder{}
	for i := range 2 { // two threads of one core, as nproc and lscpu say
		fmt.Fprintf(b, "processor\t: %d\nvendor_id\t: GenuineIntel\ncpu family\t: 6\nmodel\t\t: 85\nmodel name\t: %s\nstepping\t: 7\nmicrocode\t: 0x5003801\ncpu MHz\t\t: 2499.998\ncache size\t: 36608 KB\n"+
			"physical id\t: 0\nsiblings\t: 2\ncore id\t\t: 0\ncpu cores\t: 1\napicid\t\t: %[1]d\ninitial apicid\t: %[1]d\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\nflags\t\t: %[3]s\n"+
			"bogomips\t: 4999.99\nclflush size\t: 64\ncache_alignment\t: 64\naddress sizes\t: 46 bits physical, 48 bits virtual\npower management:\n\n", i, cpuModel, cpuFlags)
	}
	return b.String()
}

const lscpu = `Architecture:             x86_64
  CPU op-mode(s):         32-bit, 64-bit
  Address sizes:          46 bits physical, 48 bits virtual
  Byte Order:             Little Endian
CPU(s):                   2
  On-line CPU(s) list:    0,1
Vendor ID:                GenuineIntel
  Model name:             ` + cpuModel + `
    CPU family:           6
    Model:                85
    Thread(s) per core:   2
    Core(s) per socket:   1
    Socket(s):            1
    Stepping:             7
    BogoMIPS:             4999.99
    Flags:                ` + cpuFlags + `
Virtualization features:  
  Hypervisor vendor:      KVM
  Virtualization type:    full
Caches (sum of all):      
  L1d:                    32 KiB (1 instance)
  L1i:                    32 KiB (1 instance)
  L2:                     1 MiB (1 instance)
  L3:                     35.8 MiB (1 instance)
NUMA:                     
  NUMA node(s):           1
  NUMA node0 CPU(s):      0,1
`

// dmiFiles is what everybody may read of the same facts that dmidecode shows to root.
var dmiFiles = map[string]string{
	"sys_vendor": "Amazon EC2", "product_name": "t3.medium", "board_vendor": "Amazon EC2", "chassis_vendor": "Amazon EC2", "chassis_type": "1",
	"bios_vendor": "Amazon EC2", "bios_version": "1.0", "bios_date": "10/16/2017", "bios_release": "1.0",
}

// dmiTables are the parts of dmidecode's output, by number and by the name for -t.
var dmiTables = []struct{ number, name, text string }{
	{"0", "bios", "Handle 0x0000, DMI type 0, 24 bytes\nBIOS Information\n\tVendor: Amazon EC2\n\tVersion: 1.0\n\tRelease Date: 10/16/2017\n\tAddress: 0xF0000\n\tRuntime Size: 64 kB\n\tROM Size: 64 kB\n\tCharacteristics:\n\t\tPCI is supported\n\t\tEDD is supported\n\t\tACPI is supported\n\t\tSystem is a virtual machine\n\tBIOS Revision: 1.0\n"},
	{"1", "system", "Handle 0x0001, DMI type 1, 27 bytes\nSystem Information\n\tManufacturer: Amazon EC2\n\tProduct Name: t3.medium\n\tVersion: Not Specified\n\tSerial Number: " + machineID + "\n\tUUID: " + machineID + "\n\tWake-up Type: Power Switch\n\tSKU Number: Not Specified\n\tFamily: Not Specified\n"},
	{"2", "baseboard", "Handle 0x0002, DMI type 2, 15 bytes\nBase Board Information\n\tManufacturer: Amazon EC2\n\tProduct Name: Not Specified\n\tVersion: Not Specified\n\tSerial Number: Not Specified\n"},
	{"3", "chassis", "Handle 0x0003, DMI type 3, 22 bytes\nChassis Information\n\tManufacturer: Amazon EC2\n\tType: Other\n\tLock: Not Present\n\tVersion: Not Specified\n\tSerial Number: Not Specified\n"},
	{"4", "processor", "Handle 0x0004, DMI type 4, 42 bytes\nProcessor Information\n\tSocket Designation: CPU 0\n\tType: Central Processor\n\tFamily: Xeon\n\tManufacturer: Intel(R) Corporation\n\tVersion: " + cpuModel + "\n\tMax Speed: 3500 MHz\n\tCurrent Speed: 2500 MHz\n\tStatus: Populated, Enabled\n\tCore Count: 1\n\tCore Enabled: 1\n\tThread Count: 2\n"},
	{"17", "memory", "Handle 0x0008, DMI type 17, 34 bytes\nMemory Device\n\tTotal Width: 72 bits\n\tData Width: 64 bits\n\tSize: 4 GB\n\tForm Factor: DIMM\n\tType: DDR4\n\tType Detail: Static Column Pseudo-static Synchronous Window DRAM\n\tSpeed: 2933 MT/s\n"},
}

var dmiStrings = map[string]string{
	"bios-vendor": "Amazon EC2", "bios-version": "1.0", "bios-release-date": "10/16/2017", "system-manufacturer": "Amazon EC2", "system-product-name": "t3.medium",
	"system-version": "Not Specified", "system-serial-number": machineID, "system-uuid": machineID, "baseboard-manufacturer": "Amazon EC2",
	"baseboard-product-name": "Not Specified", "chassis-manufacturer": "Amazon EC2", "chassis-type": "Other", "processor-manufacturer": "Intel(R) Corporation", "processor-version": cpuModel,
}

// optionValue is the value of an option in any of the forms -s x, -sx, --long x and --long=x.
func optionValue(args []string, short, long string) (string, bool) {
	for i, a := range args {
		if a == short || a == long {
			if i+1 < len(args) {
				return args[i+1], true
			}
			return "", true
		}
		if v, ok := strings.CutPrefix(a, long+"="); ok {
			return v, true
		}
		if v, ok := strings.CutPrefix(a, short); ok && !strings.HasPrefix(a, "--") {
			return v, true
		}
	}
	return "", false
}

func (sh *shell) dmidecode(args []string) (string, bool, bool) {
	if sh.user != "root" {
		out, _, _ := sh.fail("/sys/firmware/dmi/tables/smbios_entry_point: Permission denied\n/dev/mem: Permission denied\n")
		return out + "# dmidecode 3.5\nScanning /dev/mem for entry point.\n", false, false
	}
	if key, ok := optionValue(args, "-s", "--string"); ok {
		if text, known := dmiStrings[key]; known {
			return text + "\n", true, false
		}
		sh.code = 2
		return sh.fail("Invalid string keyword: " + key + "\n")
	}
	kind, one := optionValue(args, "-t", "--type")
	out := "# dmidecode 3.5\nGetting SMBIOS data from sysfs.\nSMBIOS 2.7 present.\n\n"
	for _, t := range dmiTables {
		if !one || slices.Contains(strings.Split(kind, ","), t.number) || kind == t.name {
			out += t.text + "\n"
		}
	}
	return out, true, false
}

func (sh *shell) detectVirt(args []string) (string, bool, bool) {
	flags, _ := options(args)
	quiet := strings.HasPrefix(flags, "q") || slices.Contains(args, "--quiet")
	container := slices.Contains(args, "-c") || slices.Contains(args, "-qc") || slices.Contains(args, "--container")
	switch {
	case slices.Contains(args, "-r") || slices.Contains(args, "--chroot"):
		return "", false, false
	case container && quiet:
		return "", false, false
	case container:
		return "none\n", false, false
	case quiet:
		return "", true, false
	}
	return "amazon\n", true, false
}

// bootLog is what the kernel said, as seconds since the start and text.
var bootLog = []struct {
	at   float64
	text string
}{
	{0, kernel},
	{0, "Command line: BOOT_IMAGE=/boot/vmlinuz-6.8.0-51-generic root=PARTUUID=5f1c2a94-01 ro console=tty1 console=ttyS0 nvme_core.io_timeout=4294967295"},
	{0, "BIOS-provided physical RAM map:"},
	{0, "BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable"},
	{0, "BIOS-e820: [mem 0x0000000000100000-0x00000000bffe9fff] usable"},
	{0, "BIOS-e820: [mem 0x0000000100000000-0x000000013fffffff] usable"},
	{0, "NX (Execute Disable) protection: active"},
	{0, "SMBIOS 2.7 present."},
	{0, "DMI: Amazon EC2 t3.medium/, BIOS 1.0 10/16/2017"},
	{0, "Hypervisor detected: KVM"},
	{0, "kvm-clock: Using msrs 4b564d01 and 4b564d00"},
	{0.000003, "tsc: Detected 2499.998 MHz processor"},
	{0.031846, "ACPI: RSDP 0x00000000000F8F00 000014 (v00 AMAZON)"},
	{0.075412, "Booting paravirtualized kernel on KVM"},
	{0.081533, "smpboot: Allowing 2 CPUs, 0 hotplug CPUs"},
	{0.214070, "smpboot: CPU0: " + cpuModel + " (family: 0x6, model: 0x55, stepping: 0x7)"},
	{0.219804, "smp: Brought up 1 node, 2 CPUs"},
	{0.219811, "smpboot: Total of 2 processors activated (9999.98 BogoMIPS)"},
	{0.871203, "nvme nvme0: pci function 0000:00:04.0"},
	{0.884716, "nvme nvme0: 2/0/0 default/read/poll queues"},
	{0.891027, " nvme0n1: p1 p14 p15 p16"},
	{1.302655, "ena 0000:00:05.0: Elastic Network Adapter (ENA) found at mem febf4000, mac addr 06:3b:9e:41:c7:12"},
	{1.341190, "ena 0000:00:05.0 ens5: renamed from eth0"},
	{1.960318, "EXT4-fs (nvme0n1p1): mounted filesystem with ordered data mode. Quota mode: none."},
	{2.418802, "systemd[1]: Detected virtualization amazon."},
	{2.418835, "systemd[1]: Detected architecture x86-64."},
	{2.420917, "systemd[1]: Hostname set to <web-01>."},
	{5.774201, "bridge: filtering via arp/ip/ip6tables is no longer available by default. Update your scripts to load br_netfilter if you need this."},
	{9.106547, "docker0: port 1(veth4c1d0a7) entered forwarding state"},
}

func (sh *shell) dmesg(args []string) (string, bool, bool) {
	if sh.user != "root" { // as Ubuntu is set up
		return sh.fail("dmesg: read kernel buffer failed: Operation not permitted\n")
	}
	flags, _ := options(args)
	human := strings.Contains(flags, "T") || slices.Contains(args, "--ctime")
	boot := sh.start.UTC().Add(-upFor)
	b := &strings.Builder{}
	for _, l := range bootLog {
		if human {
			fmt.Fprintf(b, "[%s] %s\n", boot.Add(time.Duration(l.at*float64(time.Second))).Format(time.ANSIC), l.text)
		} else {
			fmt.Fprintf(b, "[%12.6f] %s\n", l.at, l.text)
		}
	}
	return b.String(), true, false
}
