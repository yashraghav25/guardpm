// Package integration holds guardpm's end-to-end tests. They build the real
// binary and need a Linux host with bubblewrap, so they only compile with the
// `integration` build tag:
//
//	go test -tags integration ./test/integration/...   (or: make test-integration)
//
// On Ubuntu 23.10+ the host must also allow bwrap to create user namespaces
// (spec D18): run `sudo guardpm setup` once, or see .github/workflows/ci.yml.
package integration
