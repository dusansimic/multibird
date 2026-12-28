package collision

import (
	"math/rand/v2"
	"net/netip"
	"reflect"
	"slices"
	"testing"
)

// claimsFromBytes makes claims in a small address space, so that many of them
// overlap. It uses each seven bytes for one claim.
func claimsFromBytes(data []byte) (candidate, host []Claim, opts Options) {
	if len(data) == 0 {
		return nil, nil, Options{}
	}
	opts.Strict = data[0]&1 == 1
	data = data[1:]

	kinds := []Kind{
		KindOverlay, KindRouted, KindDomain, KindInterface, KindRoute,
		KindGateway, KindDNS, KindTransport, KindDNSAll, "unknown",
	}
	for ; len(data) >= 7; data = data[7:] {
		var addr netip.Addr
		var bits int
		switch data[0] % 4 {
		case 0, 1:
			addr = netip.AddrFrom4([4]byte{10, data[1] % 3, data[2] % 3, data[3] % 3})
			bits = []int{0, 7, 8, 16, 24, 32, 33}[data[4]%7]
		case 2:
			addr = netip.AddrFrom16([16]byte{0: 0xfd, 5: data[1] % 3, 15: data[2] % 3})
			bits = []int{0, 7, 8, 48, 64, 128, 129}[data[4]%7]
		default:
			addr = netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: 10, 13: data[1] % 3, 14: data[2] % 3, 15: data[3] % 3})
			bits = []int{0, 80, 104, 112, 120, 128}[data[4]%6]
		}
		c := Claim{
			Prefix:    netip.PrefixFrom(addr, bits), // not valid if bits is too large
			Kind:      kinds[int(data[5])%len(kinds)],
			Profile:   []string{"", "work", "home", "lab"}[data[6]%4],
			Stopped:   data[6]&4 != 0,
			RouteID:   []string{"", "r1", "r2"}[int(data[6]>>3)%3],
			Label:     []string{"", "one", "two"}[int(data[3])%3],
			AfterMain: data[5]&0x80 != 0,
		}
		switch data[6] >> 6 {
		case 0:
			c.Profile, c.Stopped = "work", false
			candidate = append(candidate, c)
		case 1:
			opts.AllowOverlaps = append(opts.AllowOverlaps, c.Prefix)
		default:
			host = append(host, c)
		}
	}
	return candidate, host, opts
}

// checkProperties fails if a result of Check depends on the order of the input
// or breaks a basic promise.
func checkProperties(t *testing.T, data []byte, rng *rand.Rand) {
	t.Helper()
	candidate, host, opts := claimsFromBytes(data)
	got := Check(candidate, host, opts)

	for range 4 {
		c, h, a := slices.Clone(candidate), slices.Clone(host), slices.Clone(opts.AllowOverlaps)
		rng.Shuffle(len(c), func(i, j int) { c[i], c[j] = c[j], c[i] })
		rng.Shuffle(len(h), func(i, j int) { h[i], h[j] = h[j], h[i] })
		rng.Shuffle(len(a), func(i, j int) { a[i], a[j] = a[j], a[i] })
		again := Check(c, h, Options{Strict: opts.Strict, AllowOverlaps: a})
		if !reflect.DeepEqual(got, again) {
			t.Fatalf("result depends on the order\nfirst  %+v\nsecond %+v\ncandidate %+v\nhost %+v", got, again, c, h)
		}
	}

	warned := false
	for _, f := range got {
		if f.Severity == Block && warned {
			t.Fatalf("BLOCK after WARN: %q", summaries(got))
		}
		warned = f.Severity == Warn
		if f.Host.Prefix.IsValid() && f.Rule != RuleDNSAll && !f.Candidate.Prefix.Overlaps(f.Host.Prefix) {
			t.Fatalf("finding without overlap: %+v", f)
		}
		if f.Accepted && (f.Severity != Warn || !f.Acceptable()) {
			t.Fatalf("finding was accepted: %+v", f)
		}
		if f.Rule == RuleOverlay && f.Severity != Block {
			t.Fatalf("overlay finding does not block: %+v", f)
		}
	}
	if err := Render(discard{}, Report{Profile: "work", Candidate: candidate, Findings: got, Starting: true}); err != nil {
		t.Fatal(err)
	}
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }

func randomBytes(src *rand.ChaCha8, rng *rand.Rand) []byte {
	data := make([]byte, 1+7*rng.IntN(20))
	_, _ = src.Read(data) // it always fills the slice
	return data
}

func TestCheckProperties(t *testing.T) {
	src := rand.NewChaCha8([32]byte{1})
	rng := rand.New(src) //nolint:gosec // repeatable test data, not a secret
	for range 3000 {
		checkProperties(t, randomBytes(src, rng), rng)
	}
}

func FuzzCheck(f *testing.F) {
	src := rand.NewChaCha8([32]byte{2})
	rng := rand.New(src) //nolint:gosec // repeatable test data, not a secret
	for range 16 {
		f.Add(randomBytes(src, rng))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		checkProperties(t, data, rand.New(rand.NewPCG(5, 6))) //nolint:gosec // repeatable shuffle
	})
}
