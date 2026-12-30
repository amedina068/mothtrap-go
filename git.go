package mothtrap

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// shortCommit is the number of characters of a commit in a release. The other SDKs of Mothtrap
// use the same number.
const shortCommit = 7

var commitForm = regexp.MustCompile(`^[0-9a-f]{40}([0-9a-f]{24})?$`)

// findRelease looks for the release: the option, the environment, the commit in the build
// information, then the commit of .git/HEAD.
func findRelease(option string, build *buildInfo, root string) string {
	if release := firstText(option, os.Getenv("MOTHTRAP_RELEASE")); release != "" {
		return release
	}
	if commitForm.MatchString(build.revision) {
		return build.revision[:shortCommit]
	}
	if commit := gitCommit(root); commit != "" {
		return commit[:shortCommit]
	}
	return ""
}

// gitRoot is the folder where the SDK looks for .git: the project root, else the current folder.
func gitRoot(projectRoot string) string {
	if projectRoot != "" {
		return projectRoot
	}
	folder, err := os.Getwd()
	if err != nil {
		return ""
	}
	return folder
}

// gitCommit reads the commit of HEAD from the files of git. It runs no command.
func gitCommit(root string) string {
	folder := gitFolder(root)
	if folder == "" {
		return ""
	}
	head := readText(filepath.Join(folder, "HEAD"), 4096)
	if commitForm.MatchString(head) {
		return head
	}
	reference, ok := strings.CutPrefix(head, "ref: ")
	if !ok || !filepath.IsLocal(filepath.FromSlash(reference)) {
		return ""
	}
	common := folder
	if text := readText(filepath.Join(folder, "commondir"), 4096); text != "" {
		common = resolvePath(folder, text)
	}
	for _, place := range []string{folder, common} {
		if commit := readText(filepath.Join(place, filepath.FromSlash(reference)), 4096); commitForm.MatchString(commit) {
			return commit
		}
	}
	for line := range strings.Lines(readText(filepath.Join(common, "packed-refs"), 4<<20)) {
		commit, name, _ := strings.Cut(strings.TrimSpace(line), " ")
		if name == reference && commitForm.MatchString(commit) {
			return commit
		}
	}
	return ""
}

func gitFolder(root string) string {
	path := filepath.Join(root, ".git")
	info, err := os.Stat(path)
	if root == "" || err != nil {
		return ""
	}
	if info.IsDir() {
		return path
	}
	// The file of a worktree or of a submodule has "gitdir: <path>".
	if target, ok := strings.CutPrefix(readText(path, 4096), "gitdir:"); ok {
		return resolvePath(root, strings.TrimSpace(target))
	}
	return ""
}

func resolvePath(folder, path string) string {
	if filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(folder, path)
}

func readText(path string, limit int64) string {
	file, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, limit))
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}
