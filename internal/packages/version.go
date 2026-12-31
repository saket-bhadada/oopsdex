package packages

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	versionPart = regexp.MustCompile(`\d+|[a-z]+`)
	// earlyNumber is in versions like 1.0.2-0.20190823105129-775207bd45b6, which Go gives to
	// code from before 1.0.2.
	earlyNumber = regexp.MustCompile(`^(v?[\d.]+)-(\d)`)
)

// compare says whether version a is older (-1), the same (0) or newer (1) than b. The rules of
// npm, PyPI and the others differ in details, but not for the usual versions. OSV.dev
// decides which versions have a problem; this only picks the update to show.
func compare(a, b string) int {
	x, y := versionParts(a), versionParts(b)
	for i := range max(len(x), len(y)) {
		if d := part(x, i) - part(y, i); d != 0 {
			return max(-1, min(1, d))
		}
	}
	return 0
}

// sameVersion says whether two texts mean one version, like 0.20, v0.20.0 and 0.20.0+build.
// compare isn't exact enough for this: to it, 1.0.0-foo and 1.0.0-bar are the same.
func sameVersion(a, b string) bool {
	x, y := versionParts(a), versionParts(b)
	for len(x) < len(y) {
		x = append(x, "0")
	}
	for len(y) < len(x) {
		y = append(y, "0")
	}
	return slices.Equal(x, y)
}

func versionParts(version string) []string {
	version, _, _ = strings.Cut(strings.ToLower(version), "+")
	version = earlyNumber.ReplaceAllString(version, "$1-first.$2")
	return versionPart.FindAllString(strings.TrimPrefix(version, "v"), -1)
}

// part returns a number for one part of a version. 1.0 is the same as 1.0.0, a word like
// "beta" is before that, and "post" after it.
func part(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	if n, err := strconv.Atoi(parts[i]); err == nil {
		return n * 10
	}
	switch parts[i] {
	case "first":
		return -6
	case "dev":
		return -5
	case "a", "alpha":
		return -4
	case "b", "beta":
		return -3
	case "c", "rc":
		return -1
	case "post", "p", "pl", "patch":
		return 1
	}
	return -2
}

// BigStep reports whether an update can break code: another first number, or another second
// one while the first is 0. For Debian/Ubuntu versions, different epochs also count as a big
// step, and the epoch prefix itself is not treated as the major version number.
func BigStep(from, to string) bool {
	fe, fv := splitEpoch(from)
	te, tv := splitEpoch(to)
	if fe != te {
		return true
	}
	x, y := versionParts(fv), versionParts(tv)
	return part(x, 0) != part(y, 0) || part(x, 0) == 0 && part(x, 1) != part(y, 1)
}

func splitEpoch(v string) (int, string) {
	if e, rest, ok := strings.Cut(strings.TrimSpace(v), ":"); ok {
		if n, err := strconv.Atoi(e); err == nil && n >= 0 {
			return n, rest
		}
	}
	return 0, v
}

// versionRange is where a problem begins and ends. Both ends can be empty if it doesn't end.
type versionRange struct {
	introduced string
	after      bool   // the first version with the problem comes after introduced
	fixed      string // the first version without it
	last       string // or the last one with it, if nobody wrote down which one fixed it
	ecosystem  string // whose rules compare the versions. Empty for the usual ones
}

func (r versionRange) compare(a, b string) int { return compareIn(r.ecosystem, a, b) }

func (r versionRange) has(version string) bool {
	start := -1
	if r.introduced != "0" || r.after {
		start = r.compare(r.introduced, version)
	}
	return (start < 0 || start == 0 && !r.after) &&
		(r.fixed == "" || r.compare(version, r.fixed) < 0) &&
		(r.last == "" || r.compare(version, r.last) <= 0)
}

func affects(ranges []versionRange, version string) bool {
	return slices.ContainsFunc(ranges, func(r versionRange) bool { return r.has(version) })
}

// fix returns the first version after this one that is outside of all ranges. It is empty if
// the version is already outside, or if a range has no fix.
func fix(ranges []versionRange, version string) string {
	at, exact := version, false
	for range 1000 { // each step leaves one range at least
		i := slices.IndexFunc(ranges, func(r versionRange) bool { return r.has(at) })
		if i < 0 {
			break
		}
		if ranges[i].fixed == "" {
			return ""
		}
		at, exact = ranges[i].fixed, schemeOf(ranges[i].ecosystem) != usual
	}
	if at == version {
		return ""
	}
	if exact { // a version of Debian or Alpine is exactly what the list says
		return at
	}
	return strings.TrimSuffix(at, early)
}
