package packages

import (
	"cmp"
	"strconv"
	"strings"
)

// The versions of Linux packages have rules of their own, and OSV.dev uses them: in Debian,
// 1.0~rc1 is older than 1.0, and 3.0.11-1+deb12u2 is a fix of 3.0.11-1. So for these, the
// comparison is exact, also offline, where it decides which versions have a problem.

// scheme says how the versions of an ecosystem compare.
type scheme int

const (
	usual scheme = iota // npm, PyPI, Go, crates.io, Packagist
	dpkg                // Debian and Ubuntu
	apk                 // Alpine, Wolfi and Chainguard
)

func schemeOf(ecosystem string) scheme {
	switch family(ecosystem) {
	case "Debian", "Ubuntu":
		return dpkg
	case "Alpine", "Wolfi", "Chainguard":
		return apk
	}
	return usual
}

// family is an ecosystem without its release, like Debian for Debian:12. OSV.dev has one
// file with all problems of each family.
func family(ecosystem string) string {
	name, _, _ := strings.Cut(ecosystem, ":")
	return name
}

// compareIn compares two versions with the rules of an ecosystem.
func compareIn(ecosystem, a, b string) int {
	switch schemeOf(ecosystem) {
	case dpkg:
		return compareDpkg(a, b)
	case apk:
		return compareApk(a, b)
	}
	return compare(a, b)
}

// sameVersionIn says whether two texts mean one version in an ecosystem.
func sameVersionIn(ecosystem, a, b string) bool {
	if schemeOf(ecosystem) == usual {
		return sameVersion(a, b)
	}
	return compareIn(ecosystem, a, b) == 0
}

// compareDpkg compares like dpkg --compare-versions: [epoch:]upstream[-revision].
func compareDpkg(a, b string) int {
	ae, au, ar := splitDpkg(a)
	be, bu, br := splitDpkg(b)
	return cmp.Or(cmp.Compare(ae, be), sign(compareDebianPart(au, bu)), sign(compareDebianPart(ar, br)))
}

// splitDpkg splits a version. The revision begins after the last "-", so that the upstream
// version can have one too, like 1.0-beta-1-1.
func splitDpkg(v string) (epoch int, upstream, revision string) {
	v = strings.TrimSpace(v)
	if e, rest, ok := strings.Cut(v, ":"); ok {
		if n, err := strconv.Atoi(e); err == nil && n >= 0 {
			epoch, v = n, rest
		}
	}
	if i := strings.LastIndexByte(v, '-'); i >= 0 {
		return epoch, v[:i], v[i+1:]
	}
	return epoch, v, ""
}

// compareDebianPart is verrevcmp of dpkg. Parts without digits and parts of digits take turns.
// Without digits, ~ comes before everything, also before the end, and letters before other
// signs. Digits compare as numbers.
func compareDebianPart(a, b string) int {
	for a != "" || b != "" {
		for (a != "" && !isDigit(a[0])) || (b != "" && !isDigit(b[0])) {
			x, y := debianOrder(a), debianOrder(b)
			if x != y {
				return x - y
			}
			a, b = a[1:], b[1:] // both have a sign here, or they would differ
		}
		a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
		first := 0
		for a != "" && isDigit(a[0]) && b != "" && isDigit(b[0]) {
			if first == 0 {
				first = int(a[0]) - int(b[0])
			}
			a, b = a[1:], b[1:]
		}
		if a != "" && isDigit(a[0]) {
			return 1
		}
		if b != "" && isDigit(b[0]) {
			return -1
		}
		if first != 0 {
			return first
		}
	}
	return 0
}

// debianOrder is the weight of the first sign of a part, or 0 at its end.
func debianOrder(s string) int {
	switch {
	case s == "" || isDigit(s[0]):
		return 0
	case s[0] == '~':
		return -1
	case isLetter(s[0]):
		return int(s[0])
	}
	return int(s[0]) + 256
}

func isDigit(c byte) bool  { return '0' <= c && c <= '9' }
func isLetter(c byte) bool { return 'A' <= c&^0x20 && c&^0x20 <= 'Z' }

func sign(n int) int { return max(-1, min(1, n)) }

// apkVersion is a version of Alpine: 1.2.3, a letter, suffixes like _rc1, and -r4.
type apkVersion struct {
	numbers  []string // as text, because 1.02 isn't 1.2 for apk
	letter   byte
	suffixes []apkSuffix
	revision string // digits, kept as text so long numbers never overflow
}

type apkSuffix struct {
	kind   int
	number string
}

// apkSuffixes in their order. A version without one is between _rc and _cvs.
var apkSuffixes = map[string]int{"alpha": 0, "beta": 1, "pre": 2, "rc": 3, "cvs": 5, "svn": 6, "git": 7, "hg": 8, "p": 9}

const apkRelease = 4

func parseApk(v string) (apkVersion, bool) {
	var out apkVersion
	v = strings.TrimSpace(v)
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		rev := v[i+2:]
		if rev == "" || strings.Trim(rev, "0123456789") != "" {
			return out, false
		}
		out.revision, v = rev, v[:i]
	}
	main, rest, _ := strings.Cut(v, "_")
	for part := range strings.SplitSeq(main, ".") {
		if part == "" {
			return out, false
		}
		out.numbers = append(out.numbers, part)
	}
	last := out.numbers[len(out.numbers)-1]
	if c := last[len(last)-1]; !isDigit(c) {
		if !isLetter(c) || len(last) == 1 {
			return out, false
		}
		out.letter, out.numbers[len(out.numbers)-1] = c|0x20, last[:len(last)-1]
	}
	for _, n := range out.numbers {
		if strings.Trim(n, "0123456789") != "" {
			return out, false
		}
	}
	if rest == "" {
		return out, true
	}
	for s := range strings.SplitSeq(rest, "_") {
		name := strings.TrimRight(s, "0123456789")
		kind, ok := apkSuffixes[name]
		if !ok {
			return out, false
		}
		out.suffixes = append(out.suffixes, apkSuffix{kind: kind, number: s[len(name):]})
	}
	return out, true
}

// compareApk compares like apk version -t. Versions that it can't parse directly (for example
// upstream versions containing "+") still split off "-r<N>" and compare without stripping "+".
func compareApk(a, b string) int {
	x, okA := parseApk(a)
	y, okB := parseApk(b)
	if !okA || !okB {
		am, ar := splitApkRevision(strings.TrimSpace(a))
		bm, br := splitApkRevision(strings.TrimSpace(b))
		return cmp.Or(sign(compareDebianPart(am, bm)), compareUintText(ar, br))
	}
	for i := range min(len(x.numbers), len(y.numbers)) {
		if d := compareApkNumber(x.numbers[i], y.numbers[i], i == 0); d != 0 {
			return d
		}
	}
	if d := cmp.Compare(len(x.numbers), len(y.numbers)); d != 0 {
		return d
	}
	if d := cmp.Compare(x.letter, y.letter); d != 0 {
		return d
	}
	for i := range max(len(x.suffixes), len(y.suffixes)) {
		s, t := apkSuffix{kind: apkRelease}, apkSuffix{kind: apkRelease}
		if i < len(x.suffixes) {
			s = x.suffixes[i]
		}
		if i < len(y.suffixes) {
			t = y.suffixes[i]
		}
		if d := cmp.Or(cmp.Compare(s.kind, t.kind), compareUintText(s.number, t.number)); d != 0 {
			return d
		}
	}
	return compareUintText(x.revision, y.revision)
}

func splitApkRevision(v string) (main, rev string) {
	if i := strings.LastIndex(v, "-r"); i >= 0 {
		r := v[i+2:]
		if r != "" && strings.Trim(r, "0123456789") == "" {
			return v[:i], r
		}
	}
	return v, ""
}

func compareUintText(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	return cmp.Or(cmp.Compare(len(a), len(b)), strings.Compare(a, b))
}

// compareApkNumber compares one number. After the first one, apk compares a number with a
// leading zero like the digits after a decimal point.
func compareApkNumber(a, b string, first bool) int {
	if !first && (strings.HasPrefix(a, "0") || strings.HasPrefix(b, "0")) {
		return strings.Compare(strings.TrimRight(a, "0"), strings.TrimRight(b, "0"))
	}
	return compareUintText(a, b)
}
