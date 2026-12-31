package packages

import (
	"archive/tar"
	"bufio"
	"bytes"
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path"
	"slices"
	"strings"
)

// Safety bounds for untrusted Docker/OCI image archives. These are variables so tests can
// lower them without allocating gigabytes.
var (
	maxImageBytes   int64 = 4 << 30 // 4 GiB outer TAR stream
	maxLayerBytes   int64 = 2 << 30 // 2 GiB decompressed per layer
	maxOuterEntries       = 10_000
	maxLayerEntries       = 250_000
	maxTotalEntries       = 1_000_000
	maxLayers             = 256
	maxMetaFile     int64 = 16 << 20 // 16 MiB per JSON or OS/package DB file
	maxStateBytes   int64 = 64 << 20 // 64 MiB retained metadata bytes across all layers
	maxStatusDFiles       = 4_096
	maxSymlinkHops        = 16
)

const (
	maxCommandLen = 200
	whiteoutMark  = ".wh."
	whiteoutOpq   = ".wh..wh..opq"
)

var (
	errLimit    = errors.New("image exceeds safety limits")
	errNotLayer = errors.New("not a valid layer archive")
)

// Image is what ReadImage found in a Docker or OCI image archive.
type Image struct {
	OS        string                     // human-readable OS name from os-release, like "Debian GNU/Linux 12 (bookworm)"
	Ecosystem string                     // OSV ecosystem, like "Debian:12", "Ubuntu:24.04:LTS", "Alpine:v3.20"
	Layers    int                        // number of filesystem layers in the image
	Packages  []Package                  // deduplicated source packages sorted deterministically
	Details   map[[2]string]ImagePackage // [2]string{Name, Version} -> binaries and layer attribution
}

// ImagePackage describes how a source package is installed in an image.
type ImagePackage struct {
	Binaries []string // sorted unique binary package names built from this source package
	Layer    int      // 0-based layer index that introduced or last updated this version, or -1 if unknown
	Command  string   // cleaned Dockerfile/history command for Layer, if available
	InBase   bool     // true when introduced in the base layer (Layer == 0)
}

// ReadImage reads a Docker ("docker save") or OCI image TAR archive strictly in memory.
// It never writes extracted contents to disk and never executes anything from the archive.
func ReadImage(r io.Reader) (Image, error) {
	if r == nil {
		return Image{}, errors.New("no image data to read")
	}
	outerLim := &limitReader{r: r, left: maxImageBytes, name: "image archive"}
	outer := tar.NewReader(outerLim)

	jsonBlobs := map[string][]byte{}
	layers := map[string]layerDelta{}
	blobErrs := map[string]error{}
	outerLinks := map[string]string{}
	outerCount := 0
	totalEntries := 0
	var stateBytes int64

	for {
		hdr, err := outer.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			if errors.Is(err, errLimit) {
				return Image{}, err
			}
			return Image{}, fmt.Errorf("couldn't read the image archive (it may be incomplete or damaged): %w", err)
		}
		outerCount++
		if outerCount > maxOuterEntries {
			return Image{}, fmt.Errorf("%w: image archive has too many entries (more than %d)", errLimit, maxOuterEntries)
		}
		name, ok := cleanTarPath(hdr.Name)
		if !ok || name == "" || hdr.Typeflag == tar.TypeDir {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeSymlink, tar.TypeLink:
			var target string
			var valid bool
			if hdr.Typeflag == tar.TypeSymlink {
				target, valid = resolveLinkTarget(path.Dir(name), hdr.Linkname)
			} else {
				target, valid = cleanTarPath(hdr.Linkname)
			}
			if valid && target != "" {
				outerLinks[name] = target
			}
			continue
		case tar.TypeReg, tar.TypeRegA:
		default:
			continue
		}

		if isOuterJSON(name) {
			data, err := readMeta(outer, hdr.Size, name, &stateBytes)
			if err != nil {
				return Image{}, err
			}
			jsonBlobs[name] = data
			continue
		}

		var headBuf [512]byte
		n, err := io.ReadFull(outer, headBuf[:])
		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			if errors.Is(err, errLimit) {
				return Image{}, err
			}
			blobErrs[name] = err
			continue
		}
		head := headBuf[:n]
		stream := io.MultiReader(bytes.NewReader(head), outer)

		switch {
		case len(head) >= 2 && head[0] == 0x1f && head[1] == 0x8b:
			gz, gzErr := gzip.NewReader(stream)
			if gzErr != nil {
				blobErrs[name] = fmt.Errorf("corrupted compressed layer %s: %w", name, gzErr)
				continue
			}
			lim := &limitReader{r: gz, left: maxLayerBytes, name: "layer " + name}
			delta, lErr := readLayerDelta(lim, &totalEntries, &stateBytes)
			_ = gz.Close()
			if errors.Is(lErr, errLimit) {
				return Image{}, lErr
			}
			if lErr != nil {
				blobErrs[name] = fmt.Errorf("corrupted layer %s: %w", name, lErr)
				continue
			}
			layers[name] = delta

		case len(head) == 512 && isTarMagic(head):
			lim := &limitReader{r: stream, left: maxLayerBytes, name: "layer " + name}
			delta, lErr := readLayerDelta(lim, &totalEntries, &stateBytes)
			if errors.Is(lErr, errLimit) {
				return Image{}, lErr
			}
			if lErr != nil {
				blobErrs[name] = fmt.Errorf("corrupted layer %s: %w", name, lErr)
				continue
			}
			layers[name] = delta

		case looksLikeJSON(head):
			data, jErr := readMeta(stream, hdr.Size, name, &stateBytes)
			if jErr != nil {
				return Image{}, jErr
			}
			jsonBlobs[name] = data

		case len(head) == 512:
			lim := &limitReader{r: stream, left: maxLayerBytes, name: "layer " + name}
			delta, lErr := readLayerDelta(lim, &totalEntries, &stateBytes)
			if errors.Is(lErr, errLimit) {
				return Image{}, lErr
			}
			if lErr != nil {
				blobErrs[name] = fmt.Errorf("corrupted layer %s: %w", name, lErr)
				continue
			}
			layers[name] = delta

		default:
			blobErrs[name] = errNotLayer
		}
	}

	resolved, err := resolveArchive(jsonBlobs, layers, blobErrs, outerLinks)
	if err != nil {
		return Image{}, err
	}
	return replayLayers(resolved)
}

type resolvedImage struct {
	layers   []layerDelta
	commands []string
}

type dockerManifestEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

type ociIndex struct {
	Manifests []ociDescriptor `json:"manifests"`
}

type ociManifest struct {
	Config    ociDescriptor   `json:"config"`
	Layers    []ociDescriptor `json:"layers"`
	Manifests []ociDescriptor `json:"manifests"` // present if descriptor pointed to a nested index
}

type imageConfig struct {
	History []struct {
		CreatedBy  string `json:"created_by"`
		EmptyLayer bool   `json:"empty_layer"`
	} `json:"history"`
}

func resolveOuterLink(name string, links map[string]string) (string, bool) {
	cur := name
	for range maxSymlinkHops + 1 {
		next, ok := links[cur]
		if !ok {
			return cur, true
		}
		cur = next
	}
	return "", false
}

func lookupBlob(blobs map[string][]byte, links map[string]string, p string) ([]byte, bool) {
	clean, ok := cleanTarPath(p)
	if !ok {
		return nil, false
	}
	target, ok := resolveOuterLink(clean, links)
	if !ok {
		return nil, false
	}
	data, ok := blobs[target]
	return data, ok
}

func digestToPath(digest string) (string, bool) {
	alg, hex, ok := strings.Cut(digest, ":")
	if !ok || alg == "" || hex == "" {
		return "", false
	}
	return cleanTarPath(path.Join("blobs", alg, hex))
}

func resolveArchive(jsonBlobs map[string][]byte, layers map[string]layerDelta, blobErrs map[string]error, links map[string]string) (resolvedImage, error) {
	var configPath string
	var layerPaths []string

	if raw, ok := lookupBlob(jsonBlobs, links, "manifest.json"); ok {
		var entries []dockerManifestEntry
		if err := json.Unmarshal(raw, &entries); err != nil {
			return resolvedImage{}, fmt.Errorf("couldn't read manifest.json in the image archive: %w", err)
		}
		if len(entries) == 0 {
			return resolvedImage{}, errors.New("manifest.json in the image archive lists no images")
		}
		configPath = entries[0].Config
		layerPaths = entries[0].Layers
	} else if raw, ok := lookupBlob(jsonBlobs, links, "index.json"); ok {
		var idx ociIndex
		if err := json.Unmarshal(raw, &idx); err != nil {
			return resolvedImage{}, fmt.Errorf("couldn't read index.json in the image archive: %w", err)
		}
		if len(idx.Manifests) == 0 {
			return resolvedImage{}, errors.New("index.json in the image archive lists no manifests")
		}
		desc := idx.Manifests[0]
		var man ociManifest
		found := false
		for range 4 {
			mp, ok := digestToPath(desc.Digest)
			if !ok {
				return resolvedImage{}, fmt.Errorf("invalid manifest digest %q in index.json", desc.Digest)
			}
			mraw, ok := lookupBlob(jsonBlobs, links, mp)
			if !ok {
				return resolvedImage{}, fmt.Errorf("missing manifest blob %s in the image archive", mp)
			}
			man = ociManifest{}
			if err := json.Unmarshal(mraw, &man); err != nil {
				return resolvedImage{}, fmt.Errorf("couldn't read manifest blob %s: %w", mp, err)
			}
			if len(man.Layers) > 0 || man.Config.Digest != "" {
				found = true
				break
			}
			if len(man.Manifests) == 0 {
				break
			}
			desc = man.Manifests[0]
		}
		if !found {
			return resolvedImage{}, errors.New("couldn't find an image manifest in index.json")
		}
		if man.Config.Digest != "" {
			cp, ok := digestToPath(man.Config.Digest)
			if !ok {
				return resolvedImage{}, fmt.Errorf("invalid config digest %q in image manifest", man.Config.Digest)
			}
			configPath = cp
		}
		for _, ld := range man.Layers {
			lp, ok := digestToPath(ld.Digest)
			if !ok {
				return resolvedImage{}, fmt.Errorf("invalid layer digest %q in image manifest", ld.Digest)
			}
			layerPaths = append(layerPaths, lp)
		}
	} else {
		return resolvedImage{}, errors.New("this doesn't look like a Docker or OCI image archive (no manifest.json or index.json found)")
	}

	if len(layerPaths) == 0 {
		return resolvedImage{}, errors.New("the image has no layers to check")
	}
	if len(layerPaths) > maxLayers {
		return resolvedImage{}, fmt.Errorf("%w: image has too many layers (more than %d)", errLimit, maxLayers)
	}

	var commands []string
	if configPath != "" {
		craw, ok := lookupBlob(jsonBlobs, links, configPath)
		if !ok {
			return resolvedImage{}, fmt.Errorf("missing image config %s in the image archive", configPath)
		}
		var cfg imageConfig
		if err := json.Unmarshal(craw, &cfg); err != nil {
			return resolvedImage{}, fmt.Errorf("couldn't read image config %s: %w", configPath, err)
		}
		for _, h := range cfg.History {
			if h.EmptyLayer {
				continue
			}
			commands = append(commands, cleanCommand(h.CreatedBy))
		}
	}

	ordered := make([]layerDelta, 0, len(layerPaths))
	for _, lp := range layerPaths {
		clean, ok := cleanTarPath(lp)
		if !ok {
			return resolvedImage{}, fmt.Errorf("invalid layer path %q in image manifest", lp)
		}
		target, ok := resolveOuterLink(clean, links)
		if !ok {
			return resolvedImage{}, fmt.Errorf("layer link loop for %q in image archive", lp)
		}
		delta, ok := layers[target]
		if !ok {
			if err := blobErrs[target]; err != nil {
				return resolvedImage{}, err
			}
			return resolvedImage{}, fmt.Errorf("missing layer %s in the image archive", lp)
		}
		ordered = append(ordered, delta)
	}

	return resolvedImage{layers: ordered, commands: commands}, nil
}

type layerEntryKind int

const (
	entryFile layerEntryKind = iota
	entryDir
	entrySymlink
	entryHardlink
)

type layerEntry struct {
	path    string
	kind    layerEntryKind
	tracked bool
	data    []byte
	link    string
}

type layerDelta struct {
	whiteouts []string // cleaned paths to .wh.<name> or .wh..wh..opq entries
	entries   []layerEntry
	touchedDB bool
}

func readLayerDelta(r io.Reader, totalEntries *int, stateBytes *int64) (layerDelta, error) {
	tr := tar.NewReader(r)
	var delta layerDelta
	count := 0
	statusDCount := 0

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return layerDelta{}, err
		}
		count++
		*totalEntries++
		if count > maxLayerEntries {
			return layerDelta{}, fmt.Errorf("%w: layer has too many entries (more than %d)", errLimit, maxLayerEntries)
		}
		if *totalEntries > maxTotalEntries {
			return layerDelta{}, fmt.Errorf("%w: image has too many total entries (more than %d)", errLimit, maxTotalEntries)
		}
		p, ok := cleanTarPath(hdr.Name)
		if !ok || p == "" {
			continue
		}
		base := path.Base(p)
		if base == whiteoutOpq || strings.HasPrefix(base, whiteoutMark) {
			delta.whiteouts = append(delta.whiteouts, p)
			if mightAffectDB(p) {
				delta.touchedDB = true
			}
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if isInterestingDir(p) {
				delta.entries = append(delta.entries, layerEntry{path: p, kind: entryDir})
			}
		case tar.TypeSymlink:
			delta.entries = append(delta.entries, layerEntry{path: p, kind: entrySymlink, link: hdr.Linkname})
			if mightAffectDB(p) {
				delta.touchedDB = true
			}
		case tar.TypeLink:
			target, ok := cleanTarPath(hdr.Linkname)
			if !ok || target == "" {
				continue
			}
			delta.entries = append(delta.entries, layerEntry{path: p, kind: entryHardlink, link: target})
			if mightAffectDB(p) || mightAffectDB(target) {
				delta.touchedDB = true
			}
		case tar.TypeReg, tar.TypeRegA:
			tracked := isTrackedPath(p)
			if tracked {
				if isStatusDFile(p) {
					statusDCount++
					if statusDCount > maxStatusDFiles {
						return layerDelta{}, fmt.Errorf("%w: too many files in dpkg status.d (more than %d)", errLimit, maxStatusDFiles)
					}
				}
				data, err := readMeta(tr, hdr.Size, p, stateBytes)
				if err != nil {
					return layerDelta{}, err
				}
				delta.entries = append(delta.entries, layerEntry{path: p, kind: entryFile, tracked: true, data: data})
				if isDBPath(p) {
					delta.touchedDB = true
				}
			} else {
				// Still track untracked overwrites of paths that might previously have been symlinks or DB files.
				if isInterestingPath(p) {
					delta.entries = append(delta.entries, layerEntry{path: p, kind: entryFile, tracked: false})
					if isDBPath(p) {
						delta.touchedDB = true
					}
				}
				if _, err := io.Copy(io.Discard, tr); err != nil {
					return layerDelta{}, err
				}
			}
		}
	}
	return delta, nil
}

type vfs struct {
	files    map[string][]byte
	symlinks map[string]string
}

func newVFS() *vfs {
	return &vfs{files: map[string][]byte{}, symlinks: map[string]string{}}
}

func (v *vfs) deleteTree(target string) {
	delete(v.files, target)
	delete(v.symlinks, target)
	prefix := target + "/"
	for k := range v.files {
		if strings.HasPrefix(k, prefix) {
			delete(v.files, k)
		}
	}
	for k := range v.symlinks {
		if strings.HasPrefix(k, prefix) {
			delete(v.symlinks, k)
		}
	}
}

func (v *vfs) clearDir(dir string) {
	if dir == "" {
		clear(v.files)
		clear(v.symlinks)
		return
	}
	prefix := dir + "/"
	for k := range v.files {
		if strings.HasPrefix(k, prefix) {
			delete(v.files, k)
		}
	}
	for k := range v.symlinks {
		if strings.HasPrefix(k, prefix) {
			delete(v.symlinks, k)
		}
	}
}

// resolve walks every path component and follows symlinks with loop protection and root containment.
func (v *vfs) resolve(p string, followLast bool) (string, bool) {
	clean, ok := cleanTarPath(p)
	if !ok {
		return "", false
	}
	if clean == "" {
		return "", true
	}
	parts := strings.Split(clean, "/")
	hops := 0
	var resolved []string

	for len(parts) > 0 {
		seg := parts[0]
		parts = parts[1:]
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			if len(resolved) == 0 {
				return "", false
			}
			resolved = resolved[:len(resolved)-1]
			continue
		}
		cur := seg
		if len(resolved) > 0 {
			cur = strings.Join(resolved, "/") + "/" + seg
		}
		isLast := len(parts) == 0
		if target, isSym := v.symlinks[cur]; isSym && (followLast || !isLast) {
			hops++
			if hops > maxSymlinkHops {
				return "", false
			}
			var next []string
			if strings.HasPrefix(target, "/") {
				resolved = nil
				next = strings.Split(strings.TrimLeft(target, "/"), "/")
			} else {
				next = strings.Split(target, "/")
			}
			// Prepend symlink target segments before remaining path segments.
			parts = append(next, parts...)
			continue
		}
		resolved = append(resolved, seg)
	}
	return strings.Join(resolved, "/"), true
}

func (v *vfs) resolveParent(p string) (string, bool) {
	dir := path.Dir(p)
	if dir == "." {
		return p, true
	}
	realDir, ok := v.resolve(dir, true)
	if !ok {
		return "", false
	}
	return path.Join(realDir, path.Base(p)), true
}

func (v *vfs) readFile(p string) ([]byte, string, bool) {
	real, ok := v.resolve(p, true)
	if !ok || real == "" {
		return nil, "", false
	}
	data, ok := v.files[real]
	return data, real, ok
}

func (v *vfs) readDirFiles(dir string) []namedFile {
	realDir, ok := v.resolve(dir, true)
	if !ok || realDir == "" {
		return nil
	}
	prefix := realDir + "/"
	seen := map[string]bool{}
	for k := range v.files {
		if rest, ok := strings.CutPrefix(k, prefix); ok && rest != "" && !strings.Contains(rest, "/") {
			seen[rest] = true
		}
	}
	for k := range v.symlinks {
		if rest, ok := strings.CutPrefix(k, prefix); ok && rest != "" && !strings.Contains(rest, "/") {
			seen[rest] = true
		}
	}
	names := slices.Sorted(maps.Keys(seen))
	var out []namedFile
	for _, name := range names {
		full := prefix + name
		if data, _, ok := v.readFile(full); ok {
			out = append(out, namedFile{name: name, path: full, data: data})
		}
	}
	return out
}

type namedFile struct {
	name string
	path string
	data []byte
}

func (v *vfs) apply(d layerDelta) {
	// Per OCI image spec, whiteouts apply to prior layers before entries from this layer.
	for _, wh := range d.whiteouts {
		base := path.Base(wh)
		dir := path.Dir(wh)
		if dir == "." {
			dir = ""
		}
		realDir, ok := v.resolve(dir, true)
		if !ok {
			continue
		}
		if base == whiteoutOpq {
			v.clearDir(realDir)
			continue
		}
		name := strings.TrimPrefix(base, whiteoutMark)
		if name == "" || name == "." || name == ".." {
			continue
		}
		target := name
		if realDir != "" {
			target = realDir + "/" + name
		}
		v.deleteTree(target)
	}

	for _, e := range d.entries {
		target, ok := v.resolveParent(e.path)
		if !ok || target == "" {
			continue
		}
		switch e.kind {
		case entryDir:
			// Do not remove an existing directory symlink (e.g. usrmerge lib -> usr/lib).
			delete(v.files, target)
		case entrySymlink:
			v.deleteTree(target)
			v.symlinks[target] = e.link
		case entryHardlink:
			src, ok := v.resolve(e.link, true)
			if !ok || src == "" {
				continue
			}
			delete(v.symlinks, target)
			if data, ok := v.files[src]; ok {
				v.files[target] = data
			} else {
				delete(v.files, target)
			}
		case entryFile:
			delete(v.symlinks, target)
			if e.tracked {
				v.files[target] = e.data
			} else {
				delete(v.files, target)
			}
		}
	}
}

type pkgEntry struct {
	name     string
	version  string
	binaries map[string]bool
}

type dbSnapshot struct {
	files    []string
	packages map[[2]string]*pkgEntry
}

func replayLayers(res resolvedImage) (Image, error) {
	fs := newVFS()
	origin := map[[2]string]int{}
	prevKeys := map[[2]string]bool{}
	var lastDB dbSnapshot

	for i, d := range res.layers {
		fs.apply(d)
		if !d.touchedDB && i < len(res.layers)-1 {
			continue
		}
		snap, ok := readCurrentDB(fs)
		if !ok {
			prevKeys = map[[2]string]bool{}
			lastDB = dbSnapshot{}
			continue
		}
		nextKeys := make(map[[2]string]bool, len(snap.packages))
		for k := range snap.packages {
			nextKeys[k] = true
			if !prevKeys[k] {
				origin[k] = i
			}
		}
		prevKeys = nextKeys
		lastDB = snap
	}

	if len(lastDB.packages) == 0 {
		return Image{}, errors.New("found no supported OS package list in the image (Oopsdex reads Debian/Ubuntu dpkg and Alpine apk). Images like scratch cannot be checked")
	}

	osName, ecosystem, ok := detectOS(fs)
	if !ok {
		return Image{}, errors.New("couldn't identify a supported OS in the image (Oopsdex reads Debian, Ubuntu and Alpine)")
	}

	img := Image{
		OS:        osName,
		Ecosystem: ecosystem,
		Layers:    len(res.layers),
		Details:   make(map[[2]string]ImagePackage, len(lastDB.packages)),
	}
	for k, entry := range lastDB.packages {
		img.Packages = append(img.Packages, Package{
			Ecosystem: ecosystem,
			Name:      entry.name,
			Version:   entry.version,
			Files:     slices.Clone(lastDB.files),
		})
		layer := -1
		if l, ok := origin[k]; ok {
			layer = l
		}
		cmd := ""
		if layer >= 0 && layer < len(res.commands) {
			cmd = res.commands[layer]
		}
		bins := slices.Sorted(maps.Keys(entry.binaries))
		img.Details[k] = ImagePackage{
			Binaries: bins,
			Layer:    layer,
			Command:  cmd,
			InBase:   layer == 0,
		}
	}
	slices.SortFunc(img.Packages, func(a, b Package) int {
		return cmp.Or(
			cmp.Compare(a.Ecosystem, b.Ecosystem),
			cmp.Compare(a.Name, b.Name),
			compareIn(a.Ecosystem, a.Version, b.Version),
			cmp.Compare(a.Version, b.Version),
		)
	})
	return img, nil
}

func readCurrentDB(fs *vfs) (dbSnapshot, bool) {
	pkgs := map[[2]string]*pkgEntry{}
	var files []string

	foundDpkg := false
	for _, statusPath := range []string{"var/lib/dpkg/status", "usr/lib/sysimage/dpkg/status"} {
		if data, real, ok := fs.readFile(statusPath); ok {
			foundDpkg = true
			files = appendUnique(files, real)
			parseDpkg(data, true, pkgs)
		}
	}
	for _, statusDir := range []string{"var/lib/dpkg/status.d", "usr/lib/sysimage/dpkg/status.d"} {
		for _, f := range fs.readDirFiles(statusDir) {
			if strings.HasSuffix(f.name, ".md5sums") {
				continue
			}
			foundDpkg = true
			files = appendUnique(files, f.path)
			parseDpkg(f.data, false, pkgs)
		}
	}
	if foundDpkg {
		return dbSnapshot{files: files, packages: pkgs}, true
	}

	for _, apkPath := range []string{"lib/apk/db/installed", "usr/lib/apk/db/installed"} {
		if data, real, ok := fs.readFile(apkPath); ok {
			parseApkDB(data, pkgs)
			return dbSnapshot{files: []string{real}, packages: pkgs}, true
		}
	}
	return dbSnapshot{}, false
}

func addPkg(pkgs map[[2]string]*pkgEntry, srcName, srcVer, binName string) {
	srcName = strings.TrimSpace(srcName)
	srcVer = strings.TrimSpace(srcVer)
	if srcName == "" || srcVer == "" {
		return
	}
	k := [2]string{srcName, srcVer}
	e, ok := pkgs[k]
	if !ok {
		e = &pkgEntry{name: srcName, version: srcVer, binaries: map[string]bool{}}
		pkgs[k] = e
	}
	if binName != "" {
		e.binaries[binName] = true
	}
}

// parseDpkg parses Debian/Ubuntu dpkg status stanzas.
// When requireStatus is true (dpkg/status), Status must contain "install ok installed".
// When false (distroless status.d/*), entries without a Status line are included too.
func parseDpkg(data []byte, requireStatus bool, pkgs map[[2]string]*pkgEntry) {
	var pkgName, version, source, status string
	flush := func() {
		if pkgName == "" || version == "" {
			return
		}
		if status != "" {
			if !strings.Contains(status, "install ok installed") {
				return
			}
		} else if requireStatus {
			return
		}
		srcName, srcVer := pkgName, version
		if source != "" {
			if name, rest, ok := strings.Cut(source, " "); ok {
				srcName = strings.TrimSpace(name)
				if ver := strings.TrimSpace(rest); strings.HasPrefix(ver, "(") && strings.HasSuffix(ver, ")") {
					if inner := strings.TrimSpace(ver[1 : len(ver)-1]); inner != "" {
						srcVer = inner
					}
				}
			} else {
				srcName = strings.TrimSpace(source)
			}
		}
		addPkg(pkgs, srcName, srcVer, pkgName)
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			flush()
			pkgName, version, source, status = "", "", "", ""
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			continue // folded continuation line (e.g. Description)
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "Package":
			pkgName = val
		case "Version":
			version = val
		case "Source":
			source = val
		case "Status":
			status = val
		}
	}
	flush()
}

// parseApkDB parses Alpine /lib/apk/db/installed stanzas.
func parseApkDB(data []byte, pkgs map[[2]string]*pkgEntry) {
	var pkgName, version, origin string
	flush := func() {
		if pkgName == "" || version == "" {
			return
		}
		srcName := pkgName
		if origin != "" {
			srcName = origin
		}
		addPkg(pkgs, srcName, version, pkgName)
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 4<<20)
	for sc.Scan() {
		line := strings.TrimSuffix(sc.Text(), "\r")
		if line == "" {
			flush()
			pkgName, version, origin = "", "", ""
			continue
		}
		key, val, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		val = strings.TrimSpace(val)
		switch key {
		case "P":
			pkgName = val
		case "V":
			version = val
		case "o":
			origin = val
		}
	}
	flush()
}

var debianCodenames = map[string]string{
	"buster":   "10",
	"bullseye": "11",
	"bookworm": "12",
	"trixie":   "13",
	"forky":    "14",
}

func detectOS(fs *vfs) (osName, ecosystem string, ok bool) {
	var data []byte
	for _, p := range []string{"etc/os-release", "usr/lib/os-release"} {
		if d, _, found := fs.readFile(p); found {
			data = d
			break
		}
	}
	if len(data) == 0 {
		return "", "", false
	}
	kv := parseOSRelease(data)
	id := strings.ToLower(kv["ID"])
	versionID := kv["VERSION_ID"]
	pretty := kv["PRETTY_NAME"]
	if pretty == "" {
		pretty = strings.TrimSpace(kv["NAME"] + " " + versionID)
	}

	switch id {
	case "debian":
		ver := majorPart(versionID)
		if ver == "" {
			ver = debianCodenames[strings.ToLower(kv["VERSION_CODENAME"])]
		}
		if ver == "" {
			return "", "", false
		}
		return pretty, "Debian:" + ver, true

	case "ubuntu":
		if versionID == "" {
			return "", "", false
		}
		eco := "Ubuntu:" + versionID
		if strings.Contains(kv["VERSION"], "LTS") || strings.Contains(pretty, "LTS") {
			eco += ":LTS"
		}
		return pretty, eco, true

	case "alpine":
		parts := strings.Split(versionID, ".")
		if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
			return "", "", false
		}
		return pretty, "Alpine:v" + parts[0] + "." + parts[1], true
	}
	return "", "", false
}

func parseOSRelease(data []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if len(val) >= 2 && (val[0] == '"' && val[len(val)-1] == '"' || val[0] == '\'' && val[len(val)-1] == '\'') {
			val = val[1 : len(val)-1]
			val = strings.NewReplacer(`\"`, `"`, `\\`, `\`, `\$`, `$`, "\\`", "`").Replace(val)
		}
		out[key] = val
	}
	return out
}

func majorPart(v string) string {
	major, _, _ := strings.Cut(strings.TrimSpace(v), ".")
	if major == "" || strings.Trim(major, "0123456789") != "" {
		return ""
	}
	return major
}

func cleanCommand(raw string) string {
	s := strings.TrimSpace(raw)
	for _, prefix := range []string{"/bin/sh -c #(nop) ", "/bin/sh -c ", "RUN "} {
		if strings.HasPrefix(s, prefix) {
			if prefix == "RUN " {
				break
			}
			s = strings.TrimSpace(strings.TrimPrefix(s, prefix))
		}
	}
	s = strings.TrimSpace(strings.TrimSuffix(s, "# buildkit"))
	s = strings.Join(strings.Fields(s), " ")
	runes := []rune(s)
	if len(runes) > maxCommandLen {
		return strings.TrimSpace(string(runes[:maxCommandLen])) + "…"
	}
	return s
}

func cleanTarPath(raw string) (string, bool) {
	if strings.ContainsRune(raw, 0) {
		return "", false
	}
	if strings.ContainsRune(raw, '\\') {
		for seg := range strings.SplitSeq(strings.ReplaceAll(raw, "\\", "/"), "/") {
			if seg == ".." {
				return "", false
			}
		}
	}
	s := strings.TrimLeft(raw, "/")
	var parts []string
	for seg := range strings.SplitSeq(s, "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			return "", false
		default:
			parts = append(parts, seg)
		}
	}
	return strings.Join(parts, "/"), true
}

func resolveLinkTarget(fromDir, target string) (string, bool) {
	if strings.ContainsRune(target, 0) {
		return "", false
	}
	var parts []string
	if !strings.HasPrefix(target, "/") {
		if fromDir != "" && fromDir != "." {
			for seg := range strings.SplitSeq(fromDir, "/") {
				if seg != "" && seg != "." {
					parts = append(parts, seg)
				}
			}
		}
	}
	for seg := range strings.SplitSeq(strings.TrimLeft(target, "/"), "/") {
		switch seg {
		case "", ".":
			continue
		case "..":
			if len(parts) == 0 {
				return "", false
			}
			parts = parts[:len(parts)-1]
		default:
			parts = append(parts, seg)
		}
	}
	return strings.Join(parts, "/"), true
}

func readMeta(r io.Reader, declaredSize int64, name string, stateBytes *int64) ([]byte, error) {
	if declaredSize > maxMetaFile {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", errLimit, name, maxMetaFile)
	}
	data, err := io.ReadAll(io.LimitReader(r, maxMetaFile+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxMetaFile {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", errLimit, name, maxMetaFile)
	}
	*stateBytes += int64(len(data))
	if *stateBytes > maxStateBytes {
		return nil, fmt.Errorf("%w: image metadata exceeds %d bytes", errLimit, maxStateBytes)
	}
	return data, nil
}

type limitReader struct {
	r    io.Reader
	left int64
	name string
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.left <= 0 {
		var probe [1]byte
		n, err := l.r.Read(probe[:])
		if n > 0 {
			return 0, fmt.Errorf("%w: %s exceeds size limit", errLimit, l.name)
		}
		if err != nil {
			return 0, err
		}
		return 0, nil
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.r.Read(p)
	l.left -= int64(n)
	return n, err
}

func isOuterJSON(p string) bool {
	base := path.Base(p)
	return base == "manifest.json" || base == "index.json" || base == "oci-layout" || strings.HasSuffix(base, ".json")
}

func isTarMagic(head []byte) bool {
	return len(head) == 512 && string(head[257:262]) == "ustar"
}

func looksLikeJSON(head []byte) bool {
	trimmed := bytes.TrimLeft(head, " \t\r\n")
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

func isStatusDFile(p string) bool {
	for _, prefix := range []string{"var/lib/dpkg/status.d/", "usr/lib/sysimage/dpkg/status.d/"} {
		if rest, ok := strings.CutPrefix(p, prefix); ok && rest != "" && !strings.Contains(rest, "/") {
			return true
		}
	}
	return false
}

func isDBPath(p string) bool {
	switch p {
	case "var/lib/dpkg/status", "usr/lib/sysimage/dpkg/status", "lib/apk/db/installed", "usr/lib/apk/db/installed":
		return true
	}
	return isStatusDFile(p)
}

func isTrackedPath(p string) bool {
	if isDBPath(p) {
		return true
	}
	switch p {
	case "etc/os-release", "usr/lib/os-release", "lib/os-release":
		return true
	}
	return path.Base(p) == "os-release"
}

func isInterestingPath(p string) bool {
	return isTrackedPath(p) || isInterestingDir(p)
}

func isInterestingDir(p string) bool {
	switch p {
	case "etc", "usr", "usr/lib", "lib", "var", "var/lib", "var/lib/dpkg", "var/lib/dpkg/status.d",
		"usr/lib/sysimage", "usr/lib/sysimage/dpkg", "usr/lib/sysimage/dpkg/status.d",
		"lib/apk", "lib/apk/db", "usr/lib/apk", "usr/lib/apk/db":
		return true
	}
	return false
}

func mightAffectDB(p string) bool {
	if isDBPath(p) || isInterestingDir(p) {
		return true
	}
	dir := path.Dir(p)
	if dir == "." {
		return true
	}
	return isInterestingDir(dir) || strings.HasPrefix(p, "var/lib/dpkg/") || strings.HasPrefix(p, "lib/apk/") || strings.HasPrefix(p, "usr/lib/apk/") || strings.HasPrefix(p, "usr/lib/sysimage/dpkg/")
}

func appendUnique(list []string, item string) []string {
	if slices.Contains(list, item) {
		return list
	}
	return append(list, item)
}
