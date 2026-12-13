package respond

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// GitHub is what the engine needs from GitHub. Tests use the real Client
// against an httptest server, so the HTTP code is tested too.
type GitHub interface {
	CreateIssue(ctx context.Context, repo, title, body string) (string, error)
	OpenPRForBranch(ctx context.Context, repo, branch string) (number int, found bool, err error)
	CommentOnIssue(ctx context.Context, repo string, number int, body string) error
	SetRequiredReviews(ctx context.Context, repo, branch string, count int) error
	DisableWorkflow(ctx context.Context, repo, file string) error
}

// Client calls the GitHub REST API with the response token. This token can
// write, so it lives only in the runner, never in the internet-facing collector.
type Client struct {
	BaseURL string // https://api.github.com unless testing
	Token   string // MIMAMORI_RESPONSE_TOKEN
	HTTP    *http.Client
}

// NewClient returns a Client with a request timeout.
func NewClient(token string) *Client {
	return &Client{BaseURL: "https://api.github.com", Token: token, HTTP: &http.Client{Timeout: 10 * time.Second}}
}

// repoPath turns "owner/name" into an escaped "/repos/owner/name" path, so a
// crafted repo name cannot change which URL is called.
func repoPath(repo string) (string, error) {
	owner, name, ok := strings.Cut(repo, "/")
	if !ok || owner == "" || name == "" || strings.Contains(name, "/") {
		return "", fmt.Errorf("bad repo %q", repo)
	}
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name), nil
}

// call sends one request. in (if not nil) is sent as JSON; the JSON answer
// is decoded into out (if not nil). Any status outside 2xx is an error.
func (c *Client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+c.Token)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		// The error holds the path and the start of GitHub's answer. The
		// token is cut out in case a proxy or a fake server echoes headers.
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 300))
		text := strings.ReplaceAll(strings.TrimSpace(string(msg)), c.Token, "[token]")
		return fmt.Errorf("%s %s: HTTP %d: %s", method, path, resp.StatusCode, text)
	}
	if out == nil {
		return nil
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
}

// CreateIssue opens an issue and returns its web URL.
func (c *Client) CreateIssue(ctx context.Context, repo, title, body string) (string, error) {
	p, err := repoPath(repo)
	if err != nil {
		return "", err
	}
	var out struct {
		HTMLURL string `json:"html_url"`
	}
	err = c.call(ctx, http.MethodPost, p+"/issues", map[string]string{"title": title, "body": body}, &out)
	return out.HTMLURL, err
}

// OpenPRForBranch returns the number of an open pull request whose head is
// branch in the same repo, if there is one.
func (c *Client) OpenPRForBranch(ctx context.Context, repo, branch string) (int, bool, error) {
	p, err := repoPath(repo)
	if err != nil {
		return 0, false, err
	}
	owner, _, _ := strings.Cut(repo, "/")
	q := url.Values{"state": {"open"}, "head": {owner + ":" + branch}}
	var prs []struct {
		Number int `json:"number"`
	}
	if err := c.call(ctx, http.MethodGet, p+"/pulls?"+q.Encode(), nil, &prs); err != nil {
		return 0, false, err
	}
	if len(prs) == 0 {
		return 0, false, nil
	}
	return prs[0].Number, true, nil
}

// CommentOnIssue adds a comment. Pull requests are issues in the GitHub API,
// so this also comments on a PR.
func (c *Client) CommentOnIssue(ctx context.Context, repo string, number int, body string) error {
	p, err := repoPath(repo)
	if err != nil {
		return err
	}
	return c.call(ctx, http.MethodPost, fmt.Sprintf("%s/issues/%d/comments", p, number), map[string]string{"body": body}, nil)
}

// SetRequiredReviews sets how many approving reviews branch needs. The branch
// must already be protected (MIM-003 fires on an edit, so it is).
func (c *Client) SetRequiredReviews(ctx context.Context, repo, branch string, count int) error {
	p, err := repoPath(repo)
	if err != nil {
		return err
	}
	path := p + "/branches/" + url.PathEscape(branch) + "/protection/required_pull_request_reviews"
	return c.call(ctx, http.MethodPatch, path, map[string]int{"required_approving_review_count": count}, nil)
}

// DisableWorkflow stops a workflow from running. file is the workflow file
// name, e.g. "deploy.yml"; GitHub accepts it in place of the numeric ID.
func (c *Client) DisableWorkflow(ctx context.Context, repo, file string) error {
	p, err := repoPath(repo)
	if err != nil {
		return err
	}
	return c.call(ctx, http.MethodPut, p+"/actions/workflows/"+url.PathEscape(file)+"/disable", nil, nil)
}
