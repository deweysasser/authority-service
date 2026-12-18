package ui

import (
	"bytes"
	"html/template"

	"github.com/yuin/goldmark"
	"github.com/yuin/goldmark/ast"
	"github.com/yuin/goldmark/extension"
	"github.com/yuin/goldmark/parser"
	"github.com/yuin/goldmark/renderer/html"
	"github.com/yuin/goldmark/text"
	"github.com/yuin/goldmark/util"
)

// Justifications are the asker's markdown (spec §8.2): rendered without raw
// HTML (goldmark's default omits it and drops javascript: and other
// dangerous URLs), every link followed by its full URL so a misleading
// link text can't hide where it goes, and images reduced to text (the CSP
// would block remote images anyway; this also stops tracking pixels).
var md = goldmark.New(
	goldmark.WithExtensions(extension.Table, extension.Strikethrough, extension.Linkify),
	goldmark.WithParserOptions(parser.WithASTTransformers(util.Prioritized(revealLinks{}, 500))),
)

type revealLinks struct{}

func (revealLinks) Transform(doc *ast.Document, reader text.Reader, _ parser.Context) {
	src := reader.Source()
	var links []*ast.Link
	var images []*ast.Image
	_ = ast.Walk(doc, func(n ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch n := n.(type) {
		case *ast.Link:
			links = append(links, n)
		case *ast.Image:
			images = append(images, n)
			return ast.WalkSkipChildren, nil
		}
		return ast.WalkContinue, nil
	})
	for _, l := range links {
		// Dangerous URLs were dropped from the href; don't echo them either.
		if html.IsDangerousURL(l.Destination) || string(plainText(l, src)) == string(l.Destination) {
			continue
		}
		s := ast.NewString([]byte(" <" + string(l.Destination) + ">"))
		l.Parent().InsertAfter(l.Parent(), l, s)
	}
	for _, im := range images {
		s := ast.NewString([]byte("[image: " + string(plainText(im, src)) + "] <" + string(im.Destination) + ">"))
		im.Parent().ReplaceChild(im.Parent(), im, s)
	}
}

func plainText(n ast.Node, src []byte) []byte {
	var b bytes.Buffer
	_ = ast.Walk(n, func(c ast.Node, entering bool) (ast.WalkStatus, error) {
		if !entering {
			return ast.WalkContinue, nil
		}
		switch c := c.(type) {
		case *ast.Text:
			b.Write(c.Segment.Value(src))
		case *ast.String:
			b.Write(c.Value)
		}
		return ast.WalkContinue, nil
	})
	return b.Bytes()
}

// renderMarkdown renders untrusted markdown to safe HTML.
func renderMarkdown(s string) template.HTML {
	var b bytes.Buffer
	if err := md.Convert([]byte(s), &b); err != nil {
		return template.HTML(template.HTMLEscapeString(s)) // #nosec G203 -- escaped
	}
	return template.HTML(b.String()) // #nosec G203 -- goldmark without WithUnsafe: no raw HTML, dangerous URLs dropped
}
