package netguard

import (
	"bytes"
	"io"
	"net/http"
)

func bytesReader(b []byte) io.Reader { return bytes.NewReader(b) }

// drain reads (a bounded amount of) a response body so the connection can
// be reused.
func drain(resp *http.Response) ([]byte, error) {
	return io.ReadAll(io.LimitReader(resp.Body, 64<<10))
}

// Do sends req through the guard and returns up to 64 KiB of the body (webhook
// verification reads the echoed challenge).
func (c Config) Do(hc *http.Client, req *http.Request) ([]byte, int, error) {
	if _, err := c.CheckURL(req.URL.String()); err != nil {
		return nil, 0, err
	}
	resp, err := hc.Do(req) // #nosec G704 -- guarded
	if err != nil {
		return nil, 0, err
	}
	defer resp.Body.Close()
	b, err := drain(resp)
	return b, resp.StatusCode, err
}
