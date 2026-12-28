package doctor

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/dusansimic/multibird/internal/platform"
	"github.com/dusansimic/multibird/internal/registry"
)

// NetBird adds its accept rule to a chain of another program only one time:
// each daemon finds the rule of the first one by its tag, and a stop of any
// daemon removes it. So with two daemons, only one of them gets the traffic, and
// the user must add a rule for all of them.

func (d *Doctor) firewall(ctx context.Context, f facts) []Result {
	const check = "firewall"
	chains, err := d.System.FilterChains(ctx)
	if err != nil {
		r := cannot(check, err)
		r[0].Fix = "install nftables"
		return r
	}

	interfaces := make([]string, 0, len(f.profiles)+1)
	for _, p := range f.profiles {
		interfaces = append(interfaces, registry.InterfaceName(p.Name))
	}
	pattern := "wt-*"
	if f.normal {
		// The normal service uses wt0.
		interfaces = append(interfaces, "wt0")
		pattern = "wt*"
	}

	var out []Result
	firewalld, iptables := false, false
	for _, c := range chains {
		switch {
		case c.Owner == platform.OwnerFirewalld:
			firewalld = true
		case !c.Drops:
		case c.Owner == platform.OwnerIptables:
			iptables = true
		default:
			out = append(out, dropChain(c, interfaces, pattern))
		}
	}
	if iptables {
		out = append(out, Result{Check: check, Status: OK, Summary: "iptables drops packets, and each daemon adds its own accept rules there"})
	}
	if firewalld {
		var commands []string
		for _, iface := range interfaces {
			commands = append(commands, "sudo firewall-cmd --permanent --zone=trusted --add-interface="+iface)
		}
		out = append(out, Result{
			Check: check, Status: OK,
			Summary:  "firewalld runs, and each daemon adds its interface to the trusted zone (not tested)",
			Fix:      "only if peers cannot reach this computer, then sudo firewall-cmd --reload",
			Commands: commands,
		})
	}
	if len(out) == 0 {
		out = append(out, Result{Check: check, Status: OK, Summary: "no firewall chain drops the traffic of the profiles"})
	}
	return out
}

// dropChain judges a chain that drops packets and in which the daemons share
// their rules.
func dropChain(c platform.FilterChain, interfaces []string, pattern string) Result {
	const check = "firewall"
	name := fmt.Sprintf("the chain %s %s %s", c.Family, c.Table, c.Name)
	covered := func(patterns []string) bool {
		return !slices.ContainsFunc(interfaces, func(iface string) bool {
			return !slices.ContainsFunc(patterns, func(p string) bool { return matches(p, iface) })
		})
	}
	in := covered(c.Accepts)
	// Forwarded packets also go out through the interfaces.
	replies := c.Hook != "forward" || covered(append(slices.Clone(c.Replies), c.Accepts...))
	switch {
	case len(interfaces) > 0 && in && replies:
		return Result{Check: check, Status: OK, Summary: name + " drops packets, and your rule accepts the NetBird interfaces"}
	case len(interfaces) < 2:
		return Result{Check: check, Status: OK, Summary: name + " drops packets. With one NetBird daemon, it adds its own rule"}
	}

	insert := func(rule string) string {
		return fmt.Sprintf("sudo nft 'insert rule %s %s %s %s'", c.Family, c.Table, c.Name, rule)
	}
	var commands []string
	if !in {
		commands = append(commands, insert(fmt.Sprintf("iifname %q accept", pattern)))
	}
	if !replies {
		commands = append(commands, insert(fmt.Sprintf("oifname %q ct state established,related accept", pattern)))
	}
	lost := "all profiles but one get no incoming connections, and no replies unless the chain accepts established connections"
	if c.Hook == "forward" {
		lost = "the forwarded traffic of all profiles but one is lost"
	}
	return Result{
		Check: check, Status: Warn,
		Summary: fmt.Sprintf("%s drops packets, and NetBird adds its accept rule for one daemon only: %s", name, lost),
		Fix: "run the commands, and put the same rules before the drop in your firewall configuration so that they stay. " +
			"They accept what the rule of NetBird accepts; the access rules of NetBird still apply",
		Commands: commands,
	}
}

// matches reports whether an interface pattern of nftables matches iface.
func matches(pattern, iface string) bool {
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(iface, prefix)
	}
	return pattern == iface
}
