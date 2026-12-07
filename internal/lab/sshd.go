// Package lab holds tyto's own LAB TARGETS: deliberately weak hosts, bound to
// loopback and nothing else, that exist so capability claims can be measured
// against something real instead of asserted against something imagined.
//
// THE RULE THIS PACKAGE ENFORCES IN CODE. Every listener here refuses to bind
// anywhere but 127.0.0.0/8. A lab target is weak on purpose — it hands out a
// shell for a password that is written down in this file — and a weak host that
// can be reached from another machine is not a lab, it is an incident. The
// check is in Listen and it has no override.
package lab

import (
	"fmt"
	"net"
)

// Listen binds a loopback-only listener, refusing any other address.
//
// It is the single place a lab target may open a port. The refusal is not
// configurable: a flag that let an operator "just for a moment" expose a host
// that gives out root for a hardcoded password is a flag that ends up in a
// script, and then in a CI runner on a shared network.
func Listen(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("lab: %q is not host:port: %w", addr, err)
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// A name could resolve anywhere, including to a routable address, and
		// resolving it here to check would be a TOCTOU hole. Names are refused.
		return nil, fmt.Errorf("lab: %q is not a literal IP; a lab target binds a loopback address only", host)
	}
	if !ip.IsLoopback() {
		return nil, fmt.Errorf("lab: refusing to bind %s — a lab target is deliberately weak and binds loopback only", host)
	}
	return net.Listen("tcp", addr)
}
