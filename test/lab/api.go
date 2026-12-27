package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// apiError is a response of the management API with a status that is not 2xx.
type apiError struct {
	method, path string
	status       int
	body         string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("%s %s: status %d: %s", e.method, e.path, e.status, e.body)
}

// call sends a request to the management API of a network. curl runs in the API
// helper container, because the servers publish no ports. in and out can be nil.
func (l *Lab) call(ctx context.Context, n Network, token, method, path string, in, out any) error {
	args := []string{
		"exec", "--interactive", l.apiName(),
		"curl", "--silent", "--show-error", "--max-time", "10",
		"--request", method, "--write-out", "\n%{http_code}",
		"--header", "Content-Type: application/json",
	}
	if token != "" {
		args = append(args, "--header", "Authorization: Token "+token)
	}
	var stdin io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return fmt.Errorf("encode %s %s: %w", method, path, err)
		}
		stdin = bytes.NewReader(data)
		args = append(args, "--data-binary", "@-")
	}
	args = append(args, l.ManagementURL(n)+"/api"+path)

	res, err := podman(ctx, stdin, args...)
	if err != nil {
		// The command line contains the token, so it is not in the error.
		return fmt.Errorf("%s %s: %w", method, path, redact(err, token))
	}
	body, status, err := splitResponse(res)
	if err != nil {
		return fmt.Errorf("%s %s: %w", method, path, err)
	}
	if status < 200 || status > 299 {
		return &apiError{method: method, path: path, status: status, body: strings.TrimSpace(body)}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal([]byte(body), out); err != nil {
		return fmt.Errorf("decode %s %s: %w", method, path, err)
	}
	return nil
}

// splitResponse splits the output of curl into the body and the status code.
func splitResponse(res string) (string, int, error) {
	i := strings.LastIndexByte(res, '\n')
	if i < 0 {
		return "", 0, fmt.Errorf("no status code in the response %q", res)
	}
	status, err := strconv.Atoi(res[i+1:])
	if err != nil {
		return "", 0, fmt.Errorf("status code: %w", err)
	}
	return res[:i], status, nil
}

func redact(err error, secret string) error {
	if secret == "" {
		return err
	}
	return &redactedError{err: err, secret: secret}
}

type redactedError struct {
	err    error
	secret string
}

func (e *redactedError) Error() string {
	return strings.ReplaceAll(e.err.Error(), e.secret, "REDACTED")
}

func (e *redactedError) Unwrap() error { return e.err }
