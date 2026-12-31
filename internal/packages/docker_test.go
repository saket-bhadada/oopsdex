//go:build !js

package packages

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

type dockerSaveAnswer struct {
	Tar  string
	Err  string
	Code int
}

// TestMain lets this test binary act as "docker save" without needing Docker installed.
func TestMain(m *testing.M) {
	if raw := os.Getenv("OOPSDEX_TEST_DOCKER_SAVE"); raw != "" {
		var a dockerSaveAnswer
		if err := json.Unmarshal([]byte(raw), &a); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		if a.Tar != "" {
			data, err := base64.StdEncoding.DecodeString(a.Tar)
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				os.Exit(2)
			}
			_, _ = os.Stdout.Write(data)
		}
		if a.Err != "" {
			fmt.Fprint(os.Stderr, a.Err)
		}
		os.Exit(a.Code)
	}
	os.Exit(m.Run())
}

func TestReadImageFromDocker(t *testing.T) {
	tarData := makeDockerTar(t, [][]synthEntry{{
		{name: "etc/os-release", body: "ID=debian\nVERSION_ID=12\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n"},
		{name: "var/lib/dpkg/status", body: "Package: curl\nStatus: install ok installed\nVersion: 7.88.1-10\n"},
	}}, []synthHistory{{createdBy: "ADD rootfs /"}}, false)

	// 1. Valid image name invokes "docker save <image>" and parses stream.
	var gotArgs []string
	mockOK := func(args ...string) *exec.Cmd {
		gotArgs = args
		raw, _ := json.Marshal(dockerSaveAnswer{Tar: base64.StdEncoding.EncodeToString(tarData)})
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "OOPSDEX_TEST_DOCKER_SAVE="+string(raw))
		return cmd
	}
	img, err := ReadImageFrom("shop:latest", mockOK)
	if err != nil {
		t.Fatal(err)
	}
	if len(gotArgs) != 2 || gotArgs[0] != "save" || gotArgs[1] != "shop:latest" {
		t.Errorf("unexpected docker args: %v", gotArgs)
	}
	if img.Ecosystem != "Debian:12" || len(img.Packages) != 1 || img.Packages[0].Name != "curl" {
		t.Errorf("unexpected image: %+v", img)
	}

	// 2. Flag injection / empty image rejected without invoking docker.
	called := false
	mockFail := func(args ...string) *exec.Cmd {
		called = true
		return exec.Command(os.Args[0])
	}
	for _, bad := range []string{"", "--output=/tmp/pwn", "-o"} {
		if _, err := ReadImageFrom(bad, mockFail); err == nil || called {
			t.Errorf("%q: err=%v called=%v", bad, err, called)
		}
	}

	// 3. Missing docker binary -> clear message.
	missingDocker := func(args ...string) *exec.Cmd {
		return exec.Command(filepath.Join(t.TempDir(), "no-such-docker"))
	}
	if _, err := ReadImageFrom("shop:latest", missingDocker); err == nil || !strings.Contains(err.Error(), "Is Docker installed?") {
		t.Errorf("missing docker: got %v", err)
	}

	// 4. docker save failure surfaces stderr cleanly.
	noSuchImg := func(args ...string) *exec.Cmd {
		raw, _ := json.Marshal(dockerSaveAnswer{
			Err:  "Error response from daemon: No such image: nope:latest\n",
			Code: 1,
		})
		cmd := exec.Command(os.Args[0])
		cmd.Env = append(os.Environ(), "OOPSDEX_TEST_DOCKER_SAVE="+string(raw))
		return cmd
	}
	if _, err := ReadImageFrom("nope:latest", noSuchImg); err == nil || !strings.Contains(err.Error(), "No such image") {
		t.Errorf("no such image: got %v", err)
	}

	// 5. Missing .tar file reports file-not-found without invoking docker.
	called = false
	if _, err := ReadImageFrom(filepath.Join(t.TempDir(), "missing.tar"), mockFail); err == nil || !strings.Contains(err.Error(), "no file called") || called {
		t.Errorf("missing .tar: err=%v called=%v", err, called)
	}

	// 6. Existing local .tar file reads directly without invoking docker.
	tarPath := filepath.Join(t.TempDir(), "shop.tar")
	if err := os.WriteFile(tarPath, tarData, 0o644); err != nil {
		t.Fatal(err)
	}
	called = false
	img, err = ReadImageFrom(tarPath, mockFail)
	if err != nil || called || img.Ecosystem != "Debian:12" {
		t.Errorf("local .tar: err=%v called=%v img=%+v", err, called, img)
	}

	// 7. Folder path returns clear error.
	if _, err := ReadImageFrom(t.TempDir(), mockFail); err == nil || !strings.Contains(err.Error(), "is a folder") || errors.Is(err, exec.ErrNotFound) {
		t.Errorf("folder target: got %v", err)
	}

	// 8. Ensure bytes.Reader / direct ReadImage error check isn't skipped on corrupt local tar.
	badPath := filepath.Join(t.TempDir(), "bad.tar")
	_ = os.WriteFile(badPath, []byte("not a tar"), 0o644)
	if _, err := ReadImageFrom(badPath, mockFail); err == nil || !strings.Contains(err.Error(), "bad.tar") {
		t.Errorf("bad local tar: got %v", err)
	}
}
