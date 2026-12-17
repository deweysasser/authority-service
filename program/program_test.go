package program

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/zenizh/go-capturer"
)

type exited int

func TestVersionFlag(t *testing.T) {
	var program Options

	exitFunc = func(x int) { panic(exited(x)) }
	defer func() { exitFunc = os.Exit }()

	var code exited = -1
	out := capturer.CaptureStdout(func() {
		defer func() {
			if v, ok := recover().(exited); ok {
				code = v
			}
		}()
		_, _ = program.Parse([]string{"--version"})
	})

	assert.Equal(t, exited(0), code)
	assert.Equal(t, "unknown\n", out)
}
