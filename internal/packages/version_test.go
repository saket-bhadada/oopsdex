package packages

import "testing"

func TestCompare(t *testing.T) {
	// Each version is older than the next one.
	for _, list := range [][]string{
		{"0.9", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-rc.1", "1.0.0", "1.0.1", "1.0.10", "1.2", "1.10", "2.0", "10.0"},
		{"3.2.dev1", "3.2a1", "3.2b1", "3.2rc1", "3.2", "3.2.post1", "3.2.1"},
		{"v0.0.0-20230101000000-abcdefabcdef", "v0.7.0", "0.17.0", "v1.0.0"},
		{"1.0.0-RC1", "v1.0.0", "1.0.0-p1", "1.0.1"},
		// Go gives the first kind to code between two releases.
		{"1.0.1", "v1.0.2-0.20190823105129-775207bd45b6", "1.0.2-dev", "1.0.2", "2.0.0-0", "2.0.0-beta.4", "2.0.0"},
	} {
		for i := range list {
			for j := range list {
				want := max(-1, min(1, i-j))
				if got := compare(list[i], list[j]); got != want {
					t.Errorf("compare(%s, %s) = %d, want %d", list[i], list[j], got, want)
				}
			}
		}
	}
	for _, same := range [][2]string{{"1.0", "1.0.0"}, {"v1.0.0", "1.0.0"}, {"1.0.0+build5", "1.0.0"}, {"0", "0.0.0"}} {
		if compare(same[0], same[1]) != 0 {
			t.Errorf("%s and %s are the same", same[0], same[1])
		}
	}
}

func TestFix(t *testing.T) {
	django := []versionRange{
		{introduced: "2.2", fixed: "2.2.28"},
		{introduced: "3.2", fixed: "3.2.13"},
		{introduced: "4.0", fixed: "4.0.4"},
	}
	for _, tt := range []struct {
		name    string
		ranges  []versionRange
		version string
		want    string
	}{
		{"the one of the same line", django, "3.2.1", "3.2.13"},
		{"already fixed", django, "3.2.13", ""},
		{"steps: the fix of one still has another", append([]versionRange{{introduced: "3.2.10", fixed: "3.2.20"}}, django...), "3.2.1", "3.2.20"},
		{"one range after the other", composerRanges(">=7.0.0,<7.1.0|>=7.1.0,<7.2.0|>=7.2.0,<7.2.5"), "7.0.3", "7.2.5"},
		{"no fix", []versionRange{{introduced: "0"}}, "1.0", ""},
		{"without the end that Composer adds", composerRanges(">=5.0.0,<5.12.1"), "5.0.0-beta.10", "5.12.1"},
		{"only the last bad one is known", composerRanges("<=3.0.59"), "3.0.57", ""},
	} {
		if got := fix(tt.ranges, tt.version); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
		}
	}
}

func TestComposerRanges(t *testing.T) {
	for _, tt := range []struct {
		text    string
		version string
		want    bool
	}{
		{">=6.4.0,<6.4.53|>=7.4.0,<7.4.27", "v7.4.26", true},
		{">=6.4.0,<6.4.53|>=7.4.0,<7.4.27", "7.4.27", false},
		{">=6.4.0,<6.4.53|>=7.4.0,<7.4.27", "7.0.0", false},
		{"<=1.0.32|>=2.0.0,<=2.0.57", "2.0.57", true},
		{"<=1.0.32|>=2.0.0,<=2.0.57", "2.0.58", false},
		{">1.0,<2.0", "1.0", false},
		{">1.0,<2.0", "1.0.1", true},
		{"1.2.3", "1.2.3", true},
		{"=1.2.3", "1.2.4", false},
		{"*", "5.0", true},
		{" >= 1.0 , < 2.0 | 3.0 ", "3.0", true},
		{"", "1.0", false},
		// Written in other ways, all from Packagist
		{"11.0.0 - 11.5.41|12.0.0 - 12.4.24", "11.5.41", true},
		{"11.0.0 - 11.5.41|12.0.0 - 12.4.24", "11.5.42", false},
		{">=6.7.0.0 <6.7.13.1", "6.7.13.0", true},
		{">=6.7.0.0 <6.7.13.1", "6.7.13.1", false},
		{"<3.2.39,<3.3.2", "3.3.0", false},
		{"<=11.5.14 <=12.3.2", "12.0.0", false},
		{"1.2.*||2.0.1", "1.2.9", true},
		{"1.2.*||2.0.1", "1.3.0", false},
		{"^1.4", "1.9", true},
		{"^1.4", "2.0", false},
		{"11.x", "11.4.1", true},
		{"11.x", "12.0.0", false},
		{"something new", "1.0", false},
		// Before a release: Composer counts 5.0.0-beta.10 as 5.0.0 at the start, and not at the end.
		{">=5.0.0,<5.12.1", "5.0.0-beta.10", true},
		{"<4.0.0", "4.0.0-RC1", false},
		{"<4.0.0", "3.9.9", true},
		{"5.0 - 6.0", "5.0-RC1", true},
	} {
		if got := affects(composerRanges(tt.text), tt.version); got != tt.want {
			t.Errorf("%q has %s: %v, want %v", tt.text, tt.version, got, tt.want)
		}
	}
}

func TestBigStep(t *testing.T) {
	for _, tt := range []struct {
		from, to string
		want     bool
	}{
		{"4.17.15", "4.17.21", false}, {"v1.0", "1.9", false}, {"4.4.8", "8.0.2", true},
		{"0.27.3", "0.28.1", true}, {"0.27.3", "0.27.9", false}, {"0.9", "1.0", true},
		// Debian epochs
		{"1:3.0.11-1", "1:3.0.11-1+deb12u2", false},
		{"0:3.0.11-1", "3.0.11-2", false},
		{"1:1.0-1", "2:1.0-1", true},
	} {
		if got := BigStep(tt.from, tt.to); got != tt.want {
			t.Errorf("from %s to %s: %v", tt.from, tt.to, got)
		}
	}
}

func TestCompareDebian(t *testing.T) {
	for _, list := range [][]string{
		{"0~alpha1-1", "1.0~beta1", "1.0~rc1", "1.0", "2.0-1", "1:1.0-1", "1:9.9", "2:1.0"},
		{"3.0.11-1~deb12u1", "3.0.11-1~deb12u2", "3.0.11-1", "3.0.11-1+deb12u1", "3.0.11-1+deb12u2"},
		{"1:3.0.11-1~deb12u2", "1:3.0.11-1~deb12u3"},
		{"2.39-0ubuntu8.1", "2.39-0ubuntu8.2", "2.39-0ubuntu8.10"},
		{"1.0-beta-1-1", "1.0-beta-1-2", "1.0-beta-2-1"},
	} {
		for i := range list {
			for j := range list {
				want := max(-1, min(1, i-j))
				if got := compareIn("Debian:12", list[i], list[j]); got != want {
					t.Errorf("Debian compare(%s, %s) = %d, want %d", list[i], list[j], got, want)
				}
				if got := compareIn("Ubuntu:24.04:LTS", list[i], list[j]); got != want {
					t.Errorf("Ubuntu compare(%s, %s) = %d, want %d", list[i], list[j], got, want)
				}
			}
		}
	}
	for _, same := range [][2]string{{"0:1.0-1", "1.0-1"}, {"1.01", "1.1"}, {"1:01.0-01", "1:1.0-1"}} {
		if !sameVersionIn("Debian:12", same[0], same[1]) {
			t.Errorf("%s and %s should be equal in Debian", same[0], same[1])
		}
	}
}

func TestCompareAlpine(t *testing.T) {
	for _, list := range [][]string{
		{"3.1.4-r0", "3.1.4-r5", "3.1.4-r10"},
		{"1.1.1v-r0", "1.1.1w-r0"},
		{"1.0_alpha1", "1.0_beta1", "1.0_pre1", "1.0_rc1", "1.0", "1.0_cvs1", "1.0_svn1", "1.0_git1", "1.0_hg1", "1.0_p1"},
		{"1.0_alpha20230101000001", "1.0_alpha20230101000002", "1.0_alpha20240101000000"},
		{"1.42.0+dfsg-r0", "1.42.0+dfsg-r1"},
	} {
		for i := range list {
			for j := range list {
				want := max(-1, min(1, i-j))
				if got := compareIn("Alpine:v3.20", list[i], list[j]); got != want {
					t.Errorf("Alpine compare(%s, %s) = %d, want %d", list[i], list[j], got, want)
				}
			}
		}
	}
}

func TestOSRangesAndFix(t *testing.T) {
	// Debian tilde version below "0" must still match introduced:"0".
	debRange := []versionRange{{introduced: "0", fixed: "3.0.11-1~deb12u2", ecosystem: "Debian:12"}}
	if !affects(debRange, "0~alpha1-1") {
		t.Error("0~alpha1-1 should be inside Debian range introduced:0")
	}
	if !affects(debRange, "3.0.11-1~deb12u1") {
		t.Error("3.0.11-1~deb12u1 should be before 3.0.11-1~deb12u2")
	}
	if affects(debRange, "3.0.11-1~deb12u2") || affects(debRange, "3.0.11-1+deb12u2") {
		t.Error("fixed Debian versions should not be affected")
	}
	if got := fix(debRange, "3.0.11-1~deb12u1"); got != "3.0.11-1~deb12u2" {
		t.Errorf("Debian fix = %q, want 3.0.11-1~deb12u2", got)
	}

	// Debian +deb12u2 suffix must not be stripped.
	debPlus := []versionRange{{introduced: "0", fixed: "3.0.11-1+deb12u2", ecosystem: "Debian:12"}}
	if !affects(debPlus, "3.0.11-1") || !affects(debPlus, "3.0.11-1+deb12u1") || affects(debPlus, "3.0.11-1+deb12u2") {
		t.Error("Debian +deb12u2 comparison failed")
	}
	if got := fix(debPlus, "3.0.11-1+deb12u1"); got != "3.0.11-1+deb12u2" {
		t.Errorf("Debian +deb fix = %q, want 3.0.11-1+deb12u2", got)
	}

	// Alpine range & fix.
	apkRange := []versionRange{{introduced: "0", fixed: "3.1.4-r10", ecosystem: "Alpine:v3.20"}}
	if !affects(apkRange, "3.1.4-r5") || affects(apkRange, "3.1.4-r10") {
		t.Error("Alpine range check failed")
	}
	if got := fix(apkRange, "3.1.4-r5"); got != "3.1.4-r10" {
		t.Errorf("Alpine fix = %q, want 3.1.4-r10", got)
	}

	// Fix.Fix() on OS package omits bogus project-format commands and trailing colon.
	res := Result{
		Package:  Package{Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1", Files: []string{"var/lib/dpkg/status"}},
		UpdateTo: "3.0.11-1+deb12u2",
	}
	f := res.Fix()
	if f.Todo != "Update to 3.0.11-1+deb12u2 or newer." || len(f.Updates) != 0 {
		t.Errorf("unexpected OS Fix(): %+v", f)
	}
}
