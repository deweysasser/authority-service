# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

This is a template project for creating simple Go CLI utilities. It provides boilerplate for CLI parsing, logging, and building so development can focus on the actual program logic.

## Common Commands

Build the program:
```bash
make
# or
make compile
```

Run tests:
```bash
make test
# or
go test -v ./...
```

Run a single test:
```bash
go test -v ./... -run TestName
```

Lint/vet code:
```bash
make vet
```

Build Docker image:
```bash
make image
```

Install locally:
```bash
make install
```

Install development tools (staticcheck, go-critic, gosec):
```bash
make tools
```

## Architecture

### Main Entry Point (main.go:1)

The `main()` function sets up the Kong CLI parser with zerolog logging integrated into the context. It:
1. Parses CLI arguments into `program.Options`
2. Creates a context with the zerolog logger
3. Binds the context, logger, and options to Kong for dependency injection
4. Calls `kongContext.Run()` which executes `options.Run()`

### Program Package (program/)

**program.go** - Core application structure:
- `Options` struct defines all CLI flags using Kong tags
- `Parse()` initializes the Kong parser
- `Run()` is the main program entry point (currently empty template)
- `AfterApply()` hook runs after parsing to initialize logging
- Supports three output formats: auto, jsonl, terminal (auto-detects TTY)
- Logging levels: Debug, Info (default), Warn (quiet mode)

**version.go** - Version management:
- `Version` variable is injected at build time via linker flags
- The Makefile sets this to `git describe --tags --always --dirty`

### Build System

The Makefile dynamically determines the program name from the directory name. Version info is embedded during builds. Docker builds use a multi-stage process with distroless base images.

### Testing

Tests use:
- testify/assert for assertions
- bou.ke/monkey for patching os.Exit
- zenizh/go-capturer for capturing stdout

### Dependencies

- **alecthomas/kong** - CLI parsing with struct tags
- **rs/zerolog** - Structured logging with console and JSON output
- **mattn/go-colorable** - Windows color terminal support

# Development process
- all new features should be done on a feature branch and merged via PR
- After creating a PR, observe the GHA builds and make sure they pass. If they fail, fix the issue and push to the branch until they pass.
- always request a review from copilot when creating the PR
