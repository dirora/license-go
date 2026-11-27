package license

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

// MachineFingerprint returns a stable id for this machine: SHA-256 of the
// operating system's machine id, salted with salt (use your shop/product)
// so the raw id never leaves the machine and differs per vendor. 64 hex
// characters.
//
//   - Windows: HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid
//   - macOS:   IOPlatformUUID
//   - Linux:   /etc/machine-id (or /var/lib/dbus/machine-id)
func MachineFingerprint(salt string) (string, error) {
	id, err := machineID()
	if err != nil {
		return "", err
	}
	return hashComponent(salt, "", id), nil
}

// hashComponent hashes one hardware value with the salt (and component
// name, so equal values of different components never match).
func hashComponent(salt, name, value string) string {
	in := salt + ":" + strings.ToLower(strings.TrimSpace(value))
	if name != "" {
		in = salt + ":" + name + ":" + strings.ToLower(strings.TrimSpace(value))
	}
	sum := sha256.Sum256([]byte(in))
	return hex.EncodeToString(sum[:])
}

var (
	reGUID     = regexp.MustCompile(`MachineGuid\s+REG_SZ\s+(\S+)`)
	rePlatform = regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)
	reRegValue = regexp.MustCompile(`REG_SZ\s+(.+)`)
)

func machineID() (string, error) {
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command("reg", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
		if err != nil {
			return "", err
		}
		if m := reGUID.FindStringSubmatch(string(out)); m != nil {
			return m[1], nil
		}
	case "darwin":
		out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
		if err != nil {
			return "", err
		}
		if m := rePlatform.FindStringSubmatch(string(out)); m != nil {
			return m[1], nil
		}
	default:
		for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
			if b, err := os.ReadFile(p); err == nil && len(strings.TrimSpace(string(b))) > 0 {
				return string(b), nil
			}
		}
	}
	return "", errors.New("machine id not found")
}

// HardwareInfo is what the app tells the shop about the machine: salted
// hashes of hardware components (the raw values never leave the machine)
// and whether it runs in a virtual machine or container.
type HardwareInfo struct {
	Components map[string]string
	Virtual    bool
}

// vmMarkers are words in a machine's model/vendor that mean it is virtual.
var vmMarkers = []string{"vmware", "virtualbox", "kvm", "qemu", "xen", "hyper-v", "virtual machine",
	"parallels", "bochs", "bhyve", "google compute engine", "amazon ec2", "openstack"}

func looksVirtual(s string) bool {
	s = strings.ToLower(s)
	for _, m := range vmMarkers {
		if strings.Contains(s, m) {
			return true
		}
	}
	return false
}

// primaryMAC is the lowest-named physical interface's hardware address.
func primaryMAC() string {
	ifs, err := net.Interfaces()
	if err != nil {
		return ""
	}
	sort.Slice(ifs, func(i, j int) bool { return ifs[i].Name < ifs[j].Name })
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || len(i.HardwareAddr) == 0 {
			continue
		}
		name := strings.ToLower(i.Name)
		if strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "veth") || strings.HasPrefix(name, "br-") || strings.HasPrefix(name, "virbr") {
			continue
		}
		return i.HardwareAddr.String()
	}
	return ""
}

func cpuModel() string {
	switch runtime.GOOS {
	case "linux":
		if b, err := os.ReadFile("/proc/cpuinfo"); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if strings.HasPrefix(l, "model name") || strings.HasPrefix(l, "Hardware") {
					if i := strings.Index(l, ":"); i > 0 {
						return strings.TrimSpace(l[i+1:])
					}
				}
			}
		}
	case "darwin":
		if out, err := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output(); err == nil {
			return strings.TrimSpace(string(out))
		}
	case "windows":
		if out, err := exec.Command("reg", "query", `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0`, "/v", "ProcessorNameString").Output(); err == nil {
			if m := reRegValue.FindStringSubmatch(string(out)); m != nil {
				return strings.TrimSpace(m[1])
			}
		}
	}
	return ""
}

// isVirtual detects virtual machines and containers.
func isVirtual() bool {
	switch runtime.GOOS {
	case "linux":
		for _, f := range []string{"/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor", "/sys/class/dmi/id/board_vendor"} {
			if b, err := os.ReadFile(f); err == nil && looksVirtual(string(b)) {
				return true
			}
		}
		if _, err := os.Stat("/.dockerenv"); err == nil {
			return true
		}
		if b, err := os.ReadFile("/proc/1/cgroup"); err == nil {
			s := string(b)
			if strings.Contains(s, "docker") || strings.Contains(s, "kubepods") || strings.Contains(s, "containerd") || strings.Contains(s, "lxc") {
				return true
			}
		}
	case "darwin":
		if out, err := exec.Command("sysctl", "-n", "kern.hv_vmm_present").Output(); err == nil && strings.TrimSpace(string(out)) == "1" {
			return true
		}
	case "windows":
		for _, v := range []string{"SystemProductName", "SystemManufacturer"} {
			if out, err := exec.Command("reg", "query", `HKLM\HARDWARE\DESCRIPTION\System\BIOS`, "/v", v).Output(); err == nil && looksVirtual(string(out)) {
				return true
			}
		}
	}
	return false
}

// CollectHardware gathers the machine's hashed components (machine_id,
// hostname, mac, cpu, os) and the virtual-machine flag. Components that
// can't be read are left out.
func CollectHardware(salt string) HardwareInfo {
	comps := map[string]string{}
	add := func(name, value string) {
		if strings.TrimSpace(value) != "" {
			comps[name] = hashComponent(salt, name, value)
		}
	}
	if id, err := machineID(); err == nil {
		add("machine_id", id)
	}
	if h, err := os.Hostname(); err == nil {
		add("hostname", h)
	}
	add("mac", primaryMAC())
	add("cpu", cpuModel()+"|"+strconv.Itoa(runtime.NumCPU()))
	add("os", runtime.GOOS+"|"+runtime.GOARCH)
	return HardwareInfo{Components: comps, Virtual: isVirtual()}
}
