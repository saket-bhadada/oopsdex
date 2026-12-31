//go:build !js

package packages

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"regexp"
	"strings"
)

const maxDockerStderr = 64 << 10

var ansiEscape = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// ReadImageFrom reads a Docker/OCI image archive from a local TAR file or by streaming
// "docker save <target>". When docker is nil, it invokes the docker binary on PATH.
func ReadImageFrom(target string, docker func(args ...string) *exec.Cmd) (Image, error) {
	if target == "" || strings.HasPrefix(target, "-") {
		return Image{}, fmt.Errorf("%q isn't the name of a Docker image or a .tar file", target)
	}
	if info, err := os.Stat(target); err == nil {
		if info.IsDir() {
			return Image{}, fmt.Errorf("%s is a folder. Give the name of a Docker image, or a .tar file from \"docker save\"", target)
		}
		f, err := os.Open(target)
		if err != nil {
			return Image{}, err
		}
		defer f.Close()
		img, err := ReadImage(f)
		if err != nil {
			return Image{}, fmt.Errorf("%s: %w", target, err)
		}
		return img, nil
	} else if errors.Is(err, fs.ErrPermission) {
		return Image{}, err
	} else if strings.HasSuffix(strings.ToLower(target), ".tar") {
		return Image{}, fmt.Errorf("there is no file called %q", target)
	}
	return readDockerSave(target, docker)
}

func readDockerSave(image string, docker func(args ...string) *exec.Cmd) (Image, error) {
	if image == "" || strings.HasPrefix(image, "-") {
		return Image{}, fmt.Errorf("%q isn't the name of a Docker image", image)
	}
	var cmd *exec.Cmd
	if docker != nil {
		cmd = docker("save", image)
	} else {
		cmd = exec.Command("docker", "save", image)
	}
	stderr := &cappedBuffer{max: maxDockerStderr}
	cmd.Stderr = stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return Image{}, err
	}
	if err := cmd.Start(); err != nil {
		if errors.Is(err, exec.ErrNotFound) {
			return Image{}, errors.New("found no docker program on this computer. Is Docker installed?")
		}
		return Image{}, err
	}

	img, readErr := ReadImage(stdout)
	if readErr == nil {
		// Drain trailing TAR padding bytes so docker save exits cleanly instead of hitting EPIPE.
		_, _ = io.Copy(io.Discard, io.LimitReader(stdout, 1<<20))
		if waitErr := cmd.Wait(); waitErr != nil {
			return Image{}, dockerImageError(stderr.String(), waitErr)
		}
		return img, nil
	}

	_ = stdout.Close()
	if errors.Is(readErr, errLimit) && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	waitErr := cmd.Wait()
	if waitErr != nil && !errors.Is(readErr, errLimit) {
		return Image{}, dockerImageError(stderr.String(), waitErr)
	}
	return Image{}, readErr
}

func dockerImageError(stderr string, err error) error {
	msg := strings.TrimSpace(ansiEscape.ReplaceAllString(stderr, ""))
	msg = strings.ReplaceAll(msg, "\r\n", "\n")
	if msg == "" {
		return fmt.Errorf("docker stopped: %w", err)
	}
	return fmt.Errorf("docker says: %s", msg)
}

type cappedBuffer struct {
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if rem := b.max - b.buf.Len(); rem > 0 {
		b.buf.Write(p[:min(len(p), rem)])
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string { return b.buf.String() }
