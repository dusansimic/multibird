package platform

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// normalUnit is the unit that "netbird service install" makes.
const normalUnit = "netbird.service"

// linuxSystem implements System. It runs nft and iptables, so the start gate,
// which has no PATH, must not use it.
type linuxSystem struct {
	paths Paths
}

// NormalService implements System.
func (l linuxSystem) NormalService(ctx context.Context) (UnitState, error) {
	out, err := systemctl(ctx, "show", normalUnit, "--property=ActiveState,UnitFileState,Result")
	if err != nil {
		return UnitState{}, err
	}
	state := parseState(out)
	// A daemon can also run without this unit.
	if state.Active != StateActive && state.Active != StateActivating {
		dialer := net.Dialer{Timeout: time.Second}
		if conn, err := dialer.DialContext(ctx, "unix", l.paths.NormalSocket()); err == nil {
			_ = conn.Close()
			state.Active = StateActive
		}
	}
	return state, nil
}

// command runs a program and returns its standard output.
func command(ctx context.Context, args ...string) ([]byte, error) {
	var stdout, stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, args[0], args[1:]...) //nolint:gosec // G204: nft, iptables and checked names
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("%s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// Leftovers implements System.
func (l linuxSystem) Leftovers(ctx context.Context, profiles []string) ([]Leftover, error) {
	wanted := func(iface string) (string, bool) {
		name, ok := strings.CutPrefix(iface, "wt-")
		return name, ok && name != "" && (profiles == nil || slices.Contains(profiles, name))
	}
	var found []Leftover
	var errs []error

	links, err := dump(ctx, netlink.LinkList)
	if err != nil {
		errs = append(errs, fmt.Errorf("list interfaces: %w", err))
	}
	for _, link := range links {
		iface := link.Attrs().Name
		if name, ok := wanted(iface); ok {
			found = append(found, Leftover{Profile: name, What: "interface " + iface, Command: []string{"ip", "link", "delete", iface}})
		}
	}

	if _, err := exec.LookPath("nft"); err == nil {
		out, err := command(ctx, "nft", "-j", "list", "tables")
		if err == nil {
			var tables []FilterChain
			tables, err = parseTables(out)
			for _, t := range tables {
				name, ok := strings.CutPrefix(t.Table, "netbird-")
				if ok && (profiles == nil || slices.Contains(profiles, name)) {
					found = append(found, Leftover{
						Profile: name, What: "nftables table " + t.Family + " " + t.Table,
						Command: []string{"nft", "delete", "table", t.Family, t.Table},
					})
				}
			}
		}
		errs = append(errs, err)
	}

	for _, program := range wrapped {
		if _, err := exec.LookPath(program); err != nil {
			continue
		}
		out, err := command(ctx, program, "-S")
		if err != nil {
			errs = append(errs, err)
			continue
		}
		for _, rule := range netbirdRules(string(out)) {
			if name, ok := wanted(rule.iface); ok {
				found = append(found, Leftover{
					Profile: name, What: program + " rule " + strings.Join(rule.args, " "),
					Command: append([]string{program, "-D"}, rule.args...), Rule: true,
				})
			}
		}
	}
	return found, errors.Join(errs...)
}

type iptablesRule struct {
	iface string
	// args are the arguments after -A.
	args []string
}

// netbirdRules returns the accept rules that NetBird adds to the filter table,
// from the output of "iptables -S". A rule with other conditions is of another
// program or of the user.
func netbirdRules(listing string) []iptablesRule {
	var rules []iptablesRule
	for line := range strings.Lines(listing) {
		f := strings.Fields(line)
		if len(f) < 4 || f[0] != "-A" {
			continue
		}
		args, chain, direction, iface := f[1:], f[1], f[2], f[3]
		rest := strings.Join(f[4:], " ")
		in := (chain == "INPUT" || chain == "FORWARD") && direction == "-i" && rest == "-j ACCEPT"
		replies := chain == "FORWARD" && direction == "-o" && rest == "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT"
		if in || replies {
			rules = append(rules, iptablesRule{iface, args})
		}
	}
	return rules
}

// Remove implements System.
func (l linuxSystem) Remove(ctx context.Context, leftover Leftover) error {
	if _, err := command(ctx, leftover.Command...); err != nil {
		return fmt.Errorf("remove the %s: %w", leftover.What, err)
	}
	return nil
}

// UDPPorts implements System.
func (l linuxSystem) UDPPorts() (map[int]bool, error) {
	ports := map[int]bool{}
	for _, path := range l.paths.ProcUDP() {
		f, err := os.Open(path) //nolint:gosec // G304: a file of the kernel
		// A kernel without IPv6 has no udp6.
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("list UDP ports: %w", err)
		}
		lines := bufio.NewScanner(f)
		for lines.Scan() {
			fields := strings.Fields(lines.Text())
			if len(fields) < 2 {
				continue
			}
			_, hex, ok := strings.Cut(fields[1], ":")
			if port, err := strconv.ParseUint(hex, 16, 16); ok && err == nil {
				ports[int(port)] = true
			}
		}
		if err := errors.Join(lines.Err(), f.Close()); err != nil {
			return nil, fmt.Errorf("list UDP ports: %w", err)
		}
	}
	return ports, nil
}

// Installation implements System.
func (l linuxSystem) Installation(_ context.Context, netbird, self string) ([]Problem, []string, error) {
	const install = "sudo multibird install"
	s := systemd(l)
	files, err := s.files(netbird)
	if err != nil {
		return nil, nil, err
	}

	var problems []Problem
	missing := 0
	add := func(fatal bool, format string, args ...any) {
		problems = append(problems, Problem{Summary: fmt.Sprintf(format, args...), Fix: install, Fatal: fatal})
	}
	for _, f := range files {
		data, err := os.ReadFile(f.path)
		if errors.Is(err, fs.ErrNotExist) {
			add(true, "%s is missing", f.path)
			missing++
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		info, err := os.Stat(f.path)
		if err != nil {
			return nil, nil, err
		}
		if !bytes.Equal(data, f.data) || info.Mode().Perm() != f.mode {
			add(false, "%s is not what this multibird writes", f.path)
		}
	}
	for _, dir := range s.dirs() {
		if _, err := os.Stat(dir); errors.Is(err, fs.ErrNotExist) {
			add(true, "the directory %s is missing", dir)
		} else if err != nil {
			return nil, nil, err
		}
	}

	binary := l.paths.Binary()
	info, err := os.Stat(binary)
	if errors.Is(err, fs.ErrNotExist) {
		if missing == len(files) {
			return []Problem{{Summary: "multibird is not installed", Fix: install, Fatal: true}}, nil, nil
		}
		add(true, "the program %s is missing", binary)
		return problems, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	if info.Mode().Perm()&0o100 == 0 {
		add(true, "%s is not executable", binary)
	}
	resolved, err := filepath.EvalSymlinks(binary)
	if err != nil {
		return nil, nil, err
	}
	for _, home := range l.paths.HomeDirs() {
		if strings.HasPrefix(resolved, home+string(filepath.Separator)) {
			add(true, "%s is a link to %s: systemd cannot run a program in a home directory on a host with SELinux", binary, resolved)
		}
	}
	if self != "" {
		same, err := sameContent(self, binary)
		if err != nil {
			return nil, nil, err
		}
		if !same {
			problems = append(problems, Problem{
				Summary: fmt.Sprintf("%s is not the same program as %s", binary, self),
				Fix:     "sudo " + self + " install",
			})
		}
	}
	selinux, notes := l.selinux(resolved)
	return append(problems, selinux...), notes, nil
}

func sameContent(a, b string) (bool, error) {
	x, err := os.ReadFile(a) //nolint:gosec // G304: this program
	if err != nil {
		return false, fmt.Errorf("read %s: %w", a, err)
	}
	y, err := os.ReadFile(b) //nolint:gosec // G304: the installed program
	if err != nil {
		return false, fmt.Errorf("read %s: %w", b, err)
	}
	return bytes.Equal(x, y), nil
}

// selinux checks the label of the program. Without SELinux, or if SELinux does
// not enforce, there is nothing to say.
func (l linuxSystem) selinux(binary string) ([]Problem, []string) {
	enforce, err := os.ReadFile(l.paths.SELinuxEnforce())
	if err != nil || strings.TrimSpace(string(enforce)) != "1" {
		return nil, nil
	}
	buf := make([]byte, 256)
	n, err := unix.Getxattr(binary, "security.selinux", buf)
	if err != nil {
		return []Problem{{Summary: "SELinux is on, and the label of " + binary + " cannot be read: " + err.Error(), Fix: "restorecon -v " + binary}}, nil
	}
	context := strings.TrimRight(string(buf[:n]), "\x00")
	parts := strings.Split(context, ":")
	if len(parts) < 3 {
		return nil, nil
	}
	switch label := parts[2]; label {
	case "user_home_t", "user_tmp_t", "tmp_t", "admin_home_t", "data_home_t", "cache_home_t":
		return []Problem{{
			Summary: fmt.Sprintf("SELinux is on, and %s has the label type %s, which systemd cannot run", binary, label),
			Fix:     "restorecon -v " + binary,
			Fatal:   true,
		}}, nil
	default:
		return nil, []string{"SELinux is enforcing, the program has the label type " + label}
	}
}

// FilterChains implements System.
func (l linuxSystem) FilterChains(ctx context.Context) ([]FilterChain, error) {
	out, err := command(ctx, "nft", "-j", "list", "ruleset")
	if err != nil {
		return nil, fmt.Errorf("read the firewall: %w", err)
	}
	_, err = exec.LookPath("iptables")
	return parseRuleset(out, err == nil)
}

// nftObject is one entry of the JSON output of nft.
type nftObject struct {
	Table *struct {
		Family, Name string
	} `json:"table"`
	Chain *struct {
		Family, Table, Name, Type, Hook, Policy string
	} `json:"chain"`
	Rule *struct {
		Family, Table, Chain string
		Expr                 []map[string]json.RawMessage
	} `json:"rule"`
}

func parseNft(data []byte) ([]nftObject, error) {
	var out struct {
		Nftables []nftObject `json:"nftables"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("read the output of nft: %w", err)
	}
	return out.Nftables, nil
}

// parseTables returns the tables of "nft -j list tables", with family and name.
func parseTables(data []byte) ([]FilterChain, error) {
	objects, err := parseNft(data)
	var tables []FilterChain
	for _, o := range objects {
		if o.Table != nil {
			tables = append(tables, FilterChain{Family: o.Table.Family, Table: o.Table.Name})
		}
	}
	return tables, err
}

// iptablesTables are the tables that the iptables program manages.
var iptablesTables = []string{"filter", "nat", "mangle", "raw", "security"}

// parseRuleset returns the chains for incoming and forwarded packets that do
// not belong to NetBird. iptables is true if the iptables program exists.
func parseRuleset(data []byte, iptables bool) ([]FilterChain, error) {
	objects, err := parseNft(data)
	if err != nil {
		return nil, err
	}
	var chains []*FilterChain
	byName := map[[3]string]*FilterChain{}
	for _, o := range objects {
		c := o.Chain
		if c == nil || c.Type != "filter" || (c.Hook != "input" && c.Hook != "forward") ||
			!slices.Contains([]string{"ip", "ip6", "inet"}, c.Family) || strings.HasPrefix(c.Table, "netbird") {
			continue
		}
		chain := &FilterChain{Family: c.Family, Table: c.Table, Name: c.Name, Hook: c.Hook, Drops: c.Policy == "drop"}
		switch {
		case c.Table == "firewalld":
			chain.Owner = OwnerFirewalld
		case iptables && c.Family != "inet" && slices.Contains(iptablesTables, c.Table):
			chain.Owner = OwnerIptables
		}
		chains = append(chains, chain)
		byName[[3]string{c.Family, c.Table, c.Name}] = chain
	}

	// The rules are in the order of the chain. A rule after one that drops
	// everything has no effect.
	ended := map[*FilterChain]bool{}
	for _, o := range objects {
		r := o.Rule
		if r == nil {
			continue
		}
		chain := byName[[3]string{r.Family, r.Table, r.Chain}]
		if chain == nil || ended[chain] {
			continue
		}
		rule := readRule(r.Expr)
		switch {
		case rule.drops && !rule.conditional:
			chain.Drops, ended[chain] = true, true
		case rule.accepts && len(rule.in) > 0 && len(rule.out) == 0 && !rule.established && !rule.other:
			chain.Accepts = append(chain.Accepts, rule.in...)
		case rule.accepts && len(rule.out) > 0 && len(rule.in) == 0 && rule.established && !rule.other:
			chain.Replies = append(chain.Replies, rule.out...)
		}
	}

	out := make([]FilterChain, 0, len(chains))
	for _, c := range chains {
		out = append(out, *c)
	}
	return out, nil
}

type nftRule struct {
	accepts, drops bool
	// in and out are the interfaces of the conditions on iifname and oifname.
	in, out []string
	// established is a condition on established and related connections.
	established bool
	// other is true if there is another condition.
	other bool
	// conditional is true if not all packets reach the verdict.
	conditional bool
}

func readRule(expr []map[string]json.RawMessage) nftRule {
	var r nftRule
	for _, statement := range expr {
		for kind, value := range statement {
			switch kind {
			case "accept":
				r.accepts = true
			case "drop", "reject":
				r.drops = true
			case "counter", "log":
			case "match":
				r.conditional = true
				r.match(value)
			default:
				r.conditional, r.other = true, true
			}
		}
	}
	return r
}

func (r *nftRule) match(data json.RawMessage) {
	var m struct {
		Op   string
		Left struct {
			Meta struct{ Key string }
			CT   struct{ Key string }
		}
		Right json.RawMessage
	}
	if json.Unmarshal(data, &m) != nil || (m.Op != "==" && m.Op != "in") {
		r.other = true
		return
	}
	values := nftValues(m.Right)
	switch {
	case m.Left.Meta.Key == "iifname" && len(values) > 0:
		r.in = values
	case m.Left.Meta.Key == "oifname" && len(values) > 0:
		r.out = values
	case m.Left.CT.Key == "state" && slices.Contains(values, "established") && slices.Contains(values, "related"):
		r.established = true
	default:
		r.other = true
	}
}

// nftValues reads a value, a list or a set of strings.
func nftValues(data json.RawMessage) []string {
	var one string
	if json.Unmarshal(data, &one) == nil {
		return []string{one}
	}
	var list []string
	if json.Unmarshal(data, &list) == nil {
		return list
	}
	var set struct{ Set []string }
	if json.Unmarshal(data, &set) == nil {
		return set.Set
	}
	return nil
}
