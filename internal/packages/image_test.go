package packages

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

type synthEntry struct {
	name     string
	typeflag byte
	body     string
	link     string
}

type synthHistory struct {
	createdBy string
	empty     bool
}

func makeLayerTar(t *testing.T, entries []synthEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Typeflag: tf,
			Mode:     0o644,
			Linkname: e.link,
		}
		if tf == tar.TypeDir {
			hdr.Mode = 0o755
		}
		if tf == tar.TypeReg {
			hdr.Size = int64(len(e.body))
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeDockerTar(t *testing.T, layers [][]synthEntry, history []synthHistory, manifestLast bool) []byte {
	t.Helper()
	return makeDockerTarRaw(t, layers, history, manifestLast, false)
}

func makeDockerTarRaw(t *testing.T, layers [][]synthEntry, history []synthHistory, manifestLast, useSymlink bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	writeFile := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	writeSym := func(name, target string) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeSymlink, Mode: 0o777, Linkname: target}); err != nil {
			t.Fatal(err)
		}
	}

	var layerPaths []string
	var layerFiles []struct {
		path string
		blob string
		data []byte
	}
	for i, entries := range layers {
		data := makeLayerTar(t, entries)
		id := fmt.Sprintf("layer%d", i)
		lp := id + "/layer.tar"
		layerPaths = append(layerPaths, lp)
		if useSymlink {
			sum := sha256.Sum256(data)
			blob := "blobs/sha256/" + hex.EncodeToString(sum[:])
			layerFiles = append(layerFiles, struct {
				path string
				blob string
				data []byte
			}{lp, blob, data})
		} else {
			layerFiles = append(layerFiles, struct {
				path string
				blob string
				data []byte
			}{lp, lp, data})
		}
	}

	type cfgHist struct {
		CreatedBy  string `json:"created_by"`
		EmptyLayer bool   `json:"empty_layer,omitempty"`
	}
	var hist []cfgHist
	for _, h := range history {
		hist = append(hist, cfgHist{CreatedBy: h.createdBy, EmptyLayer: h.empty})
	}
	cfgBytes, _ := json.Marshal(struct {
		History []cfgHist `json:"history,omitempty"`
	}{History: hist})
	cfgPath := "config.json"

	manBytes, _ := json.Marshal([]dockerManifestEntry{{
		Config:   cfgPath,
		RepoTags: []string{"secret-repo/shop:latest"},
		Layers:   layerPaths,
	}})

	if !manifestLast {
		writeFile("manifest.json", manBytes)
	}
	writeFile(cfgPath, cfgBytes)
	for _, lf := range layerFiles {
		writeFile(lf.blob, lf.data)
		if lf.blob != lf.path {
			writeSym(lf.path, "../"+lf.blob)
		}
	}
	if manifestLast {
		writeFile("manifest.json", manBytes)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeOCITar(t *testing.T, layers [][]synthEntry, history []synthHistory, gzipLayers bool) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	writeBlob := func(data []byte) string {
		sum := sha256.Sum256(data)
		digest := "sha256:" + hex.EncodeToString(sum[:])
		name := "blobs/sha256/" + hex.EncodeToString(sum[:])
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
		return digest
	}
	writeFile := func(name string, data []byte) {
		if err := tw.WriteHeader(&tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(data))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}

	var layerDescs []ociDescriptor
	for _, entries := range layers {
		data := makeLayerTar(t, entries)
		mt := "application/vnd.oci.image.layer.v1.tar"
		if gzipLayers {
			data = gzipBytes(t, data)
			mt += "+gzip"
		}
		d := writeBlob(data)
		layerDescs = append(layerDescs, ociDescriptor{MediaType: mt, Digest: d})
	}

	type cfgHist struct {
		CreatedBy  string `json:"created_by"`
		EmptyLayer bool   `json:"empty_layer,omitempty"`
	}
	var hist []cfgHist
	for _, h := range history {
		hist = append(hist, cfgHist{CreatedBy: h.createdBy, EmptyLayer: h.empty})
	}
	cfgBytes, _ := json.Marshal(struct {
		History []cfgHist `json:"history,omitempty"`
	}{History: hist})
	cfgDigest := writeBlob(cfgBytes)

	manBytes, _ := json.Marshal(ociManifest{
		Config: ociDescriptor{MediaType: "application/vnd.oci.image.config.v1+json", Digest: cfgDigest},
		Layers: layerDescs,
	})
	manDigest := writeBlob(manBytes)

	idxBytes, _ := json.Marshal(ociIndex{
		Manifests: []ociDescriptor{{MediaType: "application/vnd.oci.image.manifest.v1+json", Digest: manDigest}},
	})
	writeFile("oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`))
	writeFile("index.json", idxBytes)

	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestParseOSRelease(t *testing.T) {
	for _, tt := range []struct {
		name string
		data string
		want string
		ok   bool
	}{
		{"debian 12", "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n", "Debian:12", true},
		{"debian 11", "ID=debian\nVERSION_ID=11\nPRETTY_NAME=\"Debian GNU/Linux 11 (bullseye)\"\n", "Debian:11", true},
		{"debian codename fallback", "ID=debian\nVERSION_CODENAME=bookworm\n", "Debian:12", true},
		{"ubuntu 24.04 lts", "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION=\"24.04.1 LTS (Noble Numbat)\"\nPRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n", "Ubuntu:24.04:LTS", true},
		{"ubuntu 22.04 lts", "ID=ubuntu\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n", "Ubuntu:22.04:LTS", true},
		{"ubuntu 23.10 non-lts", "ID=ubuntu\nVERSION_ID=\"23.10\"\nVERSION=\"23.10 (Mantic Minotaur)\"\nPRETTY_NAME=\"Ubuntu 23.10\"\n", "Ubuntu:23.10", true},
		{"alpine 3.20.3", "ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n", "Alpine:v3.20", true},
		{"unsupported", "ID=arch\nPRETTY_NAME=\"Arch Linux\"\n", "", false},
	} {
		fs := newVFS()
		fs.files["etc/os-release"] = []byte(tt.data)
		_, eco, ok := detectOS(fs)
		if ok != tt.ok || eco != tt.want {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", tt.name, eco, ok, tt.want, tt.ok)
		}
	}
}

func TestParseDpkgAndApk(t *testing.T) {
	dpkgData := `Package: libssl3
Status: install ok installed
Source: openssl
Version: 3.0.11-1~deb12u1

Package: openssl
Status: install ok installed
Version: 3.0.11-1~deb12u1

Package: libcrypto3
Status: install ok installed
Source: openssl (3.0.11-1~deb12u1)
Version: 3.0.11-1~deb12u1

Package: foo-bin
Status: install ok installed
Source: foo (1.2-3)
Version: 1.2-3+b1

Package: old-removed
Status: deinstall ok config-files
Version: 1.0-1

Package: purged
Status: purge ok not-installed
Version: 1.0-1

Package: half
Status: install ok half-configured
Version: 1.0-1
`
	pkgs := map[[2]string]*pkgEntry{}
	parseDpkg([]byte(dpkgData), true, pkgs)
	if len(pkgs) != 2 {
		t.Fatalf("got %d dpkg packages: %+v", len(pkgs), pkgs)
	}
	ssl := pkgs[[2]string{"openssl", "3.0.11-1~deb12u1"}]
	if ssl == nil {
		t.Fatalf("missing openssl source package: %+v", pkgs)
	}
	for _, b := range []string{"libcrypto3", "libssl3", "openssl"} {
		if !ssl.binaries[b] {
			t.Errorf("openssl binaries missing %q: %+v", b, ssl.binaries)
		}
	}
	if pkgs[[2]string{"foo", "1.2-3"}] == nil {
		t.Errorf("missing Source version override foo (1.2-3): %+v", pkgs)
	}

	// Distroless status.d file without Status line.
	distroless := "Package: tzdata\nVersion: 2024a-0+deb12u1\n"
	dPkgs := map[[2]string]*pkgEntry{}
	parseDpkg([]byte(distroless), false, dPkgs)
	if dPkgs[[2]string{"tzdata", "2024a-0+deb12u1"}] == nil {
		t.Errorf("distroless package missing: %+v", dPkgs)
	}

	apkData := `P:libcrypto3
V:3.1.4-r5
o:openssl

P:libssl3
V:3.1.4-r5
o:openssl

P:busybox
V:1.36.1-r29
`
	aPkgs := map[[2]string]*pkgEntry{}
	parseApkDB([]byte(apkData), aPkgs)
	if len(aPkgs) != 2 {
		t.Fatalf("got %d apk packages: %+v", len(aPkgs), aPkgs)
	}
	if a := aPkgs[[2]string{"openssl", "3.1.4-r5"}]; a == nil || !a.binaries["libcrypto3"] || !a.binaries["libssl3"] {
		t.Errorf("alpine origin dedup failed: %+v", a)
	}
	if aPkgs[[2]string{"busybox", "1.36.1-r29"}] == nil {
		t.Errorf("alpine fallback to P failed: %+v", aPkgs)
	}
}

func TestReadImageLayoutsAndAttribution(t *testing.T) {
	// 1. Legacy Docker TAR with manifest.json at the end + outer symlinks (Docker 25+ style)
	debLayers := [][]synthEntry{
		{
			{name: "etc/os-release", body: "ID=debian\nVERSION_ID=\"12\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"},
			{name: "var/lib/dpkg/status", body: "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1~deb12u1\n\nPackage: oldpkg\nStatus: install ok installed\nVersion: 1.0-1\n"},
		},
		{
			{name: "var/lib/dpkg/status", body: "Package: libssl3\nStatus: install ok installed\nSource: openssl\nVersion: 3.0.11-1~deb12u1\n\nPackage: curl\nStatus: install ok installed\nVersion: 7.88.1-10+deb12u5\n"},
		},
	}
	debHist := []synthHistory{
		{createdBy: "/bin/sh -c #(nop) ADD file:rootfs.tar.xz in /"},
		{createdBy: "ENV DEBIAN_FRONTEND=noninteractive", empty: true},
		{createdBy: "/bin/sh -c apt-get update && apt-get install -y curl # buildkit"},
	}
	data := makeDockerTarRaw(t, debLayers, debHist, true, true)
	img, err := ReadImage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	if img.Ecosystem != "Debian:12" || img.Layers != 2 || len(img.Packages) != 2 {
		t.Fatalf("unexpected debian image: %+v", img)
	}
	ssl := img.Details[[2]string{"openssl", "3.0.11-1~deb12u1"}]
	if ssl.Layer != 0 || !ssl.InBase || !slices.Equal(ssl.Binaries, []string{"libssl3"}) || ssl.Command != "ADD file:rootfs.tar.xz in /" {
		t.Errorf("unexpected openssl detail: %+v", ssl)
	}
	curl := img.Details[[2]string{"curl", "7.88.1-10+deb12u5"}]
	if curl.Layer != 1 || curl.InBase || curl.Command != "apt-get update && apt-get install -y curl" {
		t.Errorf("unexpected curl detail: %+v", curl)
	}

	// 2. OCI TAR with gzipped layers (Ubuntu 24.04 LTS)
	ubuLayers := [][]synthEntry{
		{
			{name: "usr/lib/os-release", body: "ID=ubuntu\nVERSION_ID=\"24.04\"\nVERSION=\"24.04 LTS (Noble Numbat)\"\n"},
			{name: "etc/os-release", typeflag: tar.TypeSymlink, link: "../usr/lib/os-release"},
			{name: "var/lib/dpkg/status", body: "Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3\n"},
		},
		{
			{name: "var/lib/dpkg/status", body: "Package: openssl\nStatus: install ok installed\nVersion: 3.0.13-0ubuntu3.1\n"},
		},
	}
	ociData := makeOCITar(t, ubuLayers, []synthHistory{{createdBy: "ADD rootfs /"}, {createdBy: "RUN apt-get upgrade -y"}}, true)
	img, err = ReadImage(bytes.NewReader(ociData))
	if err != nil {
		t.Fatal(err)
	}
	if img.Ecosystem != "Ubuntu:24.04:LTS" || len(img.Packages) != 1 || img.Packages[0].Version != "3.0.13-0ubuntu3.1" {
		t.Fatalf("unexpected ubuntu oci image: %+v", img)
	}
	if d := img.Details[[2]string{"openssl", "3.0.13-0ubuntu3.1"}]; d.Layer != 1 || d.InBase {
		t.Errorf("upgraded package should be attributed to layer 1: %+v", d)
	}

	// 3. Alpine TAR with usrmerge symlink /lib -> usr/lib
	alpLayers := [][]synthEntry{
		{
			{name: "etc/os-release", body: "ID=alpine\nVERSION_ID=3.20.3\nPRETTY_NAME=\"Alpine Linux v3.20\"\n"},
			{name: "lib", typeflag: tar.TypeSymlink, link: "usr/lib"},
			{name: "usr/lib/apk/db/installed", body: "P:libssl3\nV:3.3.1-r0\no:openssl\n\nP:libcrypto3\nV:3.3.1-r0\no:openssl\n\n"},
		},
	}
	alpData := makeDockerTar(t, alpLayers, []synthHistory{{createdBy: "ADD alpine-minirootfs /"}}, false)
	img, err = ReadImage(bytes.NewReader(alpData))
	if err != nil {
		t.Fatal(err)
	}
	if img.Ecosystem != "Alpine:v3.20" || len(img.Packages) != 1 || img.Packages[0].Name != "openssl" {
		t.Fatalf("unexpected alpine image: %+v", img)
	}
}

func TestReadImageWhiteoutsAndSymlinkSafety(t *testing.T) {
	// .wh.status deletes package DB -> error (not clean).
	deleted := makeDockerTar(t, [][]synthEntry{
		{
			{name: "etc/os-release", body: "ID=debian\nVERSION_ID=12\n"},
			{name: "var/lib/dpkg/status", body: "Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10\n"},
		},
		{
			{name: "var/lib/dpkg/.wh.status"},
		},
	}, nil, false)
	if _, err := ReadImage(bytes.NewReader(deleted)); err == nil || !strings.Contains(err.Error(), "no supported OS package list") {
		t.Errorf("deleted dpkg/status should fail, got %v", err)
	}

	// .wh..wh..opq wipes status.d and repopulates only the new package.
	opaque := makeDockerTar(t, [][]synthEntry{
		{
			{name: "etc/os-release", body: "ID=debian\nVERSION_ID=12\n"},
			{name: "var/lib/dpkg/status.d/old", body: "Package: old\nVersion: 1.0\n"},
		},
		{
			{name: "var/lib/dpkg/status.d/.wh..wh..opq"},
			{name: "var/lib/dpkg/status.d/new", body: "Package: new\nVersion: 2.0\n"},
			{name: "var/lib/dpkg/status.d/new.md5sums", body: "deadbeef file\n"},
		},
	}, nil, false)
	img, err := ReadImage(bytes.NewReader(opaque))
	if err != nil {
		t.Fatal(err)
	}
	if len(img.Packages) != 1 || img.Packages[0].Name != "new" {
		t.Fatalf("opaque whiteout leaked old file: %+v", img.Packages)
	}

	// Symlink loop and escaping symlink must fail cleanly without panic or hang.
	loop := makeDockerTar(t, [][]synthEntry{
		{
			{name: "etc/os-release", typeflag: tar.TypeSymlink, link: "os-release-b"},
			{name: "etc/os-release-b", typeflag: tar.TypeSymlink, link: "os-release"},
			{name: "var/lib/dpkg/status", body: "Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10\n"},
		},
	}, nil, false)
	if _, err := ReadImage(bytes.NewReader(loop)); err == nil {
		t.Error("symlink loop should return an error")
	}

	escape := makeDockerTar(t, [][]synthEntry{
		{
			{name: "etc/os-release", typeflag: tar.TypeSymlink, link: "../../../../etc/passwd"},
			{name: "var/lib/dpkg/status", body: "Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10\n"},
		},
	}, nil, false)
	if _, err := ReadImage(bytes.NewReader(escape)); err == nil {
		t.Error("escaping symlink should return an error")
	}
}

func TestReadImageScratchAndAdversarial(t *testing.T) {
	// scratch image (empty layer, no package DB)
	scratch := makeDockerTar(t, [][]synthEntry{{}}, nil, false)
	if _, err := ReadImage(bytes.NewReader(scratch)); err == nil || !strings.Contains(err.Error(), "scratch") {
		t.Errorf("scratch image should error cleanly, got %v", err)
	}

	// Truncated TAR
	valid := makeDockerTar(t, [][]synthEntry{{
		{name: "etc/os-release", body: "ID=debian\nVERSION_ID=12\n"},
		{name: "var/lib/dpkg/status", body: "Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10\n"},
	}}, nil, false)
	if _, err := ReadImage(bytes.NewReader(valid[:len(valid)/2])); err == nil {
		t.Error("truncated TAR should fail")
	}

	// Corrupted gzip layer
	var badGzip bytes.Buffer
	tw := tar.NewWriter(&badGzip)
	corrupt := []byte{0x1f, 0x8b, 0x08, 0x00, 0xde, 0xad, 0xbe, 0xef}
	tw.WriteHeader(&tar.Header{Name: "layer0/layer.tar", Mode: 0o644, Size: int64(len(corrupt))})
	tw.Write(corrupt)
	man, _ := json.Marshal([]dockerManifestEntry{{Layers: []string{"layer0/layer.tar"}}})
	tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(man))})
	tw.Write(man)
	tw.Close()
	if _, err := ReadImage(bytes.NewReader(badGzip.Bytes())); err == nil {
		t.Error("corrupted gzip layer should fail")
	}

	// Path traversal entries are safely ignored
	trav := makeDockerTar(t, [][]synthEntry{{
		{name: "../../etc/os-release", body: "ID=debian\nVERSION_ID=12\n"},
		{name: "var/lib/dpkg/status", body: "Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10\n"},
	}}, nil, false)
	if _, err := ReadImage(bytes.NewReader(trav)); err == nil {
		t.Error("path traversal os-release should have been ignored")
	}

	// Oversized metadata file stops early without reading the whole stream.
	oldMeta := maxMetaFile
	maxMetaFile = 1024
	defer func() { maxMetaFile = oldMeta }()
	var bombLayer bytes.Buffer
	ltw := tar.NewWriter(&bombLayer)
	ltw.WriteHeader(&tar.Header{Name: "etc/os-release", Mode: 0o644, Size: 5000})
	ltw.Write(bytes.Repeat([]byte("A"), 5000))
	ltw.Close()
	var bombOuter bytes.Buffer
	otw := tar.NewWriter(&bombOuter)
	otw.WriteHeader(&tar.Header{Name: "layer0/layer.tar", Mode: 0o644, Size: int64(bombLayer.Len())})
	otw.Write(bombLayer.Bytes())
	man, _ = json.Marshal([]dockerManifestEntry{{Layers: []string{"layer0/layer.tar"}}})
	otw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(man))})
	otw.Write(man)
	otw.Close()
	if _, err := ReadImage(bytes.NewReader(bombOuter.Bytes())); !errors.Is(err, errLimit) {
		t.Errorf("oversized metadata should return errLimit, got %v", err)
	}

	// Entry count cap
	oldMax := maxLayerEntries
	maxLayerEntries = 5
	defer func() { maxLayerEntries = oldMax }()
	var many []synthEntry
	for i := range 10 {
		many = append(many, synthEntry{name: fmt.Sprintf("f%d", i), body: "x"})
	}
	capped := makeDockerTar(t, [][]synthEntry{many}, nil, false)
	if _, err := ReadImage(bytes.NewReader(capped)); !errors.Is(err, errLimit) {
		t.Errorf("excessive entries should return errLimit, got %v", err)
	}

	// Verify zero temp files are created while scanning.
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	t.Setenv("TEMP", tmp)
	t.Setenv("TMP", tmp)
	if _, err := ReadImage(bytes.NewReader(valid)); err != nil {
		t.Fatal(err)
	}
	if entries, err := os.ReadDir(tmp); err != nil || len(entries) != 0 {
		t.Errorf("expected no temp files written, found %v (err %v)", entries, err)
	}
}
