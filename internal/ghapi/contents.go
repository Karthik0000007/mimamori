// Package ghapi is a tiny read-only GitHub REST client: it only fetches file
// contents at a given commit, which is all the collector needs.
package ghapi

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrNotFound means the file does not exist at that commit (for example it was
// added by the push, so it is missing at the "before" commit).
var ErrNotFound = errors.New("not found")

// maxFile caps a fetched file. Workflow files are small; this stops a huge
// file from using up memory.
const maxFile = 1 << 20 // 1 MiB

// FileFetcher is what the normalizer needs. It is an interface so tests can
// pass a fake that returns canned files instead of calling GitHub.
type FileFetcher interface {
	FileAt(ctx context.Context, repo, path, ref string) ([]byte, error)
}

// Client fetches files through the GitHub Contents API.
type Client struct {
	BaseURL string // https://api.github.com unless testing
	Token   string // fine-grained token with read-only Contents; may be empty
	HTTP    *http.Client
}

// NewClient returns a Client with a request timeout.
func NewClient(token string) *Client {
	return &Client{
		BaseURL: "https://api.github.com",
		Token:   token,
		HTTP:    &http.Client{Timeout: 5 * time.Second},
	}
}

// FileAt returns the raw contents of path in repo ("owner/name") at ref.
func (c *Client) FileAt(ctx context.Context, repo, path, ref string) ([]byte, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok {
		return nil, fmt.Errorf("bad repo %q", repo)
	}
	// Escape every path segment so a crafted file name cannot change the URL.
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	u := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s",
		c.BaseURL, url.PathEscape(owner), url.PathEscape(name),
		strings.Join(segs, "/"), url.QueryEscape(ref))

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github.raw+json") // file bytes, not base64 JSON
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close() // always close the body or the connection leaks

	switch {
	case resp.StatusCode == http.StatusNotFound:
		return nil, ErrNotFound
	case resp.StatusCode != http.StatusOK:
		return nil, fmt.Errorf("GET %s/%s@%s: HTTP %d", repo, path, ref, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > maxFile {
		return nil, fmt.Errorf("%s/%s@%s is larger than %d bytes", repo, path, ref, maxFile)
	}
	return b, nil
}
