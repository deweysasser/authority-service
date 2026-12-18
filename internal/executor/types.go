package executor

// The built-in workflow types.
import (
	_ "github.com/deweysasser/authority-service/internal/workflow/execwf"
	_ "github.com/deweysasser/authority-service/internal/workflow/onecli"
	_ "github.com/deweysasser/authority-service/internal/workflow/sshca"
	_ "github.com/deweysasser/authority-service/internal/workflow/sshkeys"
)
