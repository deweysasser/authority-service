package ui

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestMarkdownIsSafe(t *testing.T) {
	cases := map[string]struct{ in, has, not string }{
		"raw html":       {"text <script>alert(1)</script>", "text", "<script"},
		"inline html":    {`a <img src=x onerror=alert(1)> b`, "a", "onerror"},
		"js link":        {`[click](javascript:alert(1))`, "click", "javascript:"},
		"link revealed":  {`[the ticket](https://evil.example/x)`, `the ticket</a> &lt;https://evil.example/x&gt;`, ""},
		"autolink plain": {`see https://ok.example/a`, `>https://ok.example/a</a>`, "&lt;https://ok.example/a&gt;"},
		"image as text":  {`![logo](https://t.example/p.gif)`, "[image: logo] &lt;https://t.example/p.gif&gt;", "<img"},
		"data url":       {`[x](data:text/html;base64,PHNjcmlwdD4=)`, "x", `href="data:`},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			out := string(renderMarkdown(c.in))
			assert.Contains(t, out, c.has)
			if c.not != "" {
				assert.NotContains(t, out, c.not)
			}
		})
	}
}
