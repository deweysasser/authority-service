package notify

import (
	"errors"
	"net/url"
	"regexp"
)

var (
	emailRE = regexp.MustCompile(`[^\s<>"'@]+@[^\s<>"'@]+\.[A-Za-z]{2,}`)
	phoneRE = regexp.MustCompile(`\+[1-9][0-9]{6,14}`)
	urlRE   = regexp.MustCompile(`https?://[^\s"']+`)
)

// redactedError keeps errors.Is/As working while its text hides
// addresses: channel addresses and callback URLs are never logged or
// stored (spec §12).
type redactedError struct {
	msg string
	err error
}

func (e redactedError) Error() string { return e.msg }
func (e redactedError) Unwrap() error { return e.err }

// redact rewrites err's text without URLs (scheme and host kept), email
// addresses or phone numbers.
func redact(err error) error {
	if err == nil {
		return nil
	}
	var p errPermanent
	permanentErr := errors.As(err, &p)
	msg := err.Error()
	var ue *url.Error
	if errors.As(err, &ue) {
		host := ""
		if u, perr := url.Parse(ue.URL); perr == nil {
			host = u.Scheme + "://" + u.Host
		}
		msg = ue.Op + " " + host + ": " + urlRE.ReplaceAllString(ue.Err.Error(), "<url>")
	} else {
		msg = urlRE.ReplaceAllStringFunc(msg, func(s string) string {
			if u, perr := url.Parse(s); perr == nil && u.Host != "" {
				return u.Scheme + "://" + u.Host + "/…"
			}
			return "<url>"
		})
	}
	msg = emailRE.ReplaceAllString(msg, "<email>")
	msg = phoneRE.ReplaceAllString(msg, "<phone>")
	out := error(redactedError{msg: msg, err: err})
	if permanentErr {
		out = permanent(out)
	}
	return out
}
