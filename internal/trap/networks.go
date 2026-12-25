package trap

import (
	"bufio"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// Network is who an address belongs to. The country is where the network is registered,
// and a visitor may sit somewhere else.
type Network struct {
	IP      string `json:"ip"`
	Country string `json:"country,omitempty"` // two letters
	AS      uint32 `json:"as,omitempty"`
	Owner   string `json:"owner,omitempty"`
}

// Networks looks addresses up in a file that the owner put there, in the format of
// iptoasn.com: first address, last address, AS number, country and owner, split by tabs.
// Nothing about a visitor leaves the machine.
type Networks struct {
	File string

	table atomic.Pointer[netTable]
	read  time.Time // when the file that is loaded was last changed
}

type netRange[T any] struct {
	first, last T
	owner       uint32
}

type netTable struct {
	v4     []netRange[[4]byte]
	v6     []netRange[[16]byte]
	owners []Network
}

const maxRanges = 3_000_000

// Run loads the file, and again whenever it changes.
func (n *Networks) Run() {
	for {
		n.refresh()
		time.Sleep(time.Minute)
	}
}

func (n *Networks) refresh() {
	info, err := os.Stat(n.File)
	if err != nil {
		if !errors.Is(err, fs.ErrNotExist) {
			slog.Error("could not read the list of networks", "err", err)
		}
		return
	}
	if info.ModTime().Equal(n.read) {
		return
	}
	n.read = info.ModTime() // a bad file is not tried again until it changes
	t, err := loadNetworks(n.File)
	if err != nil {
		slog.Error("could not read the list of networks", "err", err)
		return
	}
	n.table.Store(t)
	slog.Info("list of networks loaded", "ranges", len(t.v4)+len(t.v6))
}

func loadNetworks(file string) (*netTable, error) {
	f, err := os.Open(filepath.Clean(file))
	if err != nil {
		return nil, err
	}
	defer shut(f)
	var r io.Reader = f
	if strings.HasSuffix(file, ".gz") {
		z, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		r = z
	}
	t := &netTable{}
	known, next := map[Network]uint32{}, uint32(0)
	lines := bufio.NewScanner(r)
	for n := 1; lines.Scan(); n++ {
		if n > maxRanges {
			return nil, errors.New("the file is too long")
		}
		f := strings.SplitN(lines.Text(), "\t", 5)
		if len(f) < 5 {
			return nil, fmt.Errorf("line %d has %d columns, want 5", n, len(f))
		}
		first, err1 := netip.ParseAddr(f[0])
		last, err2 := netip.ParseAddr(f[1])
		as, err3 := strconv.ParseUint(f[2], 10, 32)
		if err := errors.Join(err1, err2, err3); err != nil {
			return nil, fmt.Errorf("line %d: %w", n, err)
		}
		if first.Is4() != last.Is4() || last.Less(first) {
			return nil, fmt.Errorf("line %d is no range", n)
		}
		if as == 0 { // nobody routes it
			continue
		}
		who := Network{AS: uint32(as), Owner: clean(f[4], 100)}
		if len(f[3]) == 2 {
			who.Country = strings.ToUpper(clean(f[3], 2))
		}
		i, ok := known[who]
		if !ok {
			i = next
			next++
			who.Owner = strings.Clone(who.Owner)
			known[who], t.owners = i, append(t.owners, who)
		}
		if first.Is4() {
			t.v4 = append(t.v4, netRange[[4]byte]{first.As4(), last.As4(), i})
		} else {
			t.v6 = append(t.v6, netRange[[16]byte]{first.As16(), last.As16(), i})
		}
	}
	if err := lines.Err(); err != nil {
		return nil, err
	}
	if len(t.owners) == 0 {
		return nil, errors.New("the file has no networks in it")
	}
	slices.SortFunc(t.v4, func(a, b netRange[[4]byte]) int { return slices.Compare(a.first[:], b.first[:]) })
	slices.SortFunc(t.v6, func(a, b netRange[[16]byte]) int { return slices.Compare(a.first[:], b.first[:]) })
	return t, nil
}

func (n *Networks) known() bool { return n != nil && n.table.Load() != nil }

func (n *Networks) find(ip string) Network {
	out := Network{IP: ip}
	a, err := netip.ParseAddr(ip)
	if err != nil || !n.known() {
		return out
	}
	t := n.table.Load()
	var owner uint32
	var ok bool
	if a = a.Unmap(); a.Is4() {
		b := a.As4()
		i, exact := slices.BinarySearchFunc(t.v4, b, func(r netRange[[4]byte], b [4]byte) int { return slices.Compare(r.first[:], b[:]) })
		if !exact {
			i--
		}
		if ok = i >= 0 && slices.Compare(b[:], t.v4[i].last[:]) <= 0; ok {
			owner = t.v4[i].owner
		}
	} else {
		b := a.As16()
		i, exact := slices.BinarySearchFunc(t.v6, b, func(r netRange[[16]byte], b [16]byte) int { return slices.Compare(r.first[:], b[:]) })
		if !exact {
			i--
		}
		if ok = i >= 0 && slices.Compare(b[:], t.v6[i].last[:]) <= 0; ok {
			owner = t.v6[i].owner
		}
	}
	if ok {
		out = t.owners[owner]
		out.IP = ip
	}
	return out
}
