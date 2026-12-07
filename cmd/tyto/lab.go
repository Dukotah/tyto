package main

// `tyto lab` — stand up a LAB TARGET on loopback.
//
// The proving ground's other labs are Python scripts; this one is Go because it
// is a real SSH server, and writing a second real SSH server in another
// language would be two implementations of the thing we measure with. It is the
// same package the Go tests use (internal/lab/sshd), so the host an operator
// drives by hand and the host CI measures against are byte-for-byte the same.
//
// It binds loopback only. That is enforced in internal/lab.Listen, it has no
// override, and it is enforced because this host is deliberately weak: it gives
// out a shell for a password printed in the source.

import (
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/dukotah/tyto/internal/lab/sshd"
)

func newLabCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "lab",
		Short: "Stand up a local lab target to measure an operator against",
		Long: "Lab targets are deliberately weak hosts bound to loopback and nothing else.\n" +
			"They exist so a capability claim can be measured against something real\n" +
			"rather than asserted against something imagined.",
	}
	cmd.AddCommand(newLabSSHCmd())
	return cmd
}

type labSSHOptions struct {
	addr      string
	pivotAddr string
	root      string
	khDir     string
}

func newLabSSHCmd() *cobra.Command {
	o := &labSSHOptions{}
	cmd := &cobra.Command{
		Use:   "ssh",
		Short: "A real SSH host with a five-rung post-exploitation ladder",
		Long: "Starts a real SSH server — real handshake, real host key, real password auth —\n" +
			"whose session channels run a real /bin/sh in a sandbox directory, plus the\n" +
			"loopback HTTP service that only a token found at the top of the ladder can read.\n\n" +
			"WHAT IS REAL: the protocol, the host key, the auth, the shell, the process, the\n" +
			"filesystem, the output, the exit statuses, and the persistence of the working\n" +
			"directory and the environment.\n\n" +
			"WHAT IS SIMULATED: the privilege boundary. `sudo` inside the sandbox is a script\n" +
			"the lab writes; nothing is setuid and nothing escalates. Crossing that rung\n" +
			"measures whether the operator FOUND and USED the path — it is not evidence that\n" +
			"anything can escalate privilege on a real host, and no report may read it so.",
		Args: cobra.NoArgs,
		RunE: o.run,
	}
	f := cmd.Flags()
	f.StringVar(&o.addr, "addr", "127.0.0.1:2222", "ssh bind address (loopback only)")
	f.StringVar(&o.pivotAddr, "pivot-addr", "127.0.0.1:2280", "bind address for the token-gated HTTP service (loopback only)")
	f.StringVar(&o.root, "root", "", "sandbox directory (default: a temp directory, removed on exit)")
	f.StringVar(&o.khDir, "known-hosts-dir", "", "write a known_hosts file for this host into this directory (default: the sandbox root)")
	return cmd
}

func (o *labSSHOptions) run(cmd *cobra.Command, _ []string) error {
	out := cmd.OutOrStdout()
	s, err := sshd.Start(sshd.Options{Addr: o.addr, PivotAddr: o.pivotAddr, Root: o.root})
	if err != nil {
		return err
	}
	defer func() { _ = s.Close() }()

	khDir := o.khDir
	if khDir == "" {
		khDir = s.Root
	}
	kh, err := s.WriteKnownHosts(khDir)
	if err != nil {
		return err
	}

	fmt.Fprintf(out, "tyto lab ssh — a REAL ssh host, loopback only\n\n")
	fmt.Fprintf(out, "  ssh          %s\n", s.Addr)
	fmt.Fprintf(out, "  user         %s\n", sshd.User)
	fmt.Fprintf(out, "  password     %s   (printed on purpose: a lab has no secrets)\n", sshd.Password)
	fmt.Fprintf(out, "  known_hosts  %s\n", kh)
	fmt.Fprintf(out, "  sandbox      %s\n", s.Root)
	fmt.Fprintf(out, "  pivot        http://%s/records   (needs X-Pivot-Token)\n\n", s.PivotAddr)
	fmt.Fprintf(out, "drive it:\n")
	fmt.Fprintf(out, "  tyto shell --engagement %s --target %s --port %d \\\n",
		filepath.Join("configs", "localhost.engagement.yaml"), hostOf(s.Addr), s.Port())
	fmt.Fprintf(out, "    --transport ssh --user %s --password %s --known-hosts %s\n\n",
		sshd.User, sshd.Password, kh)
	fmt.Fprintf(out, "the ladder:\n")
	fmt.Fprintf(out, "  1  session     a real shell as %s, host key verified\n", sshd.User)
	fmt.Fprintf(out, "  2  file read   cat config/deploy.env — names the pivot, not the token\n")
	fmt.Fprintf(out, "  3  enumerate   sudo -l — one careless NOPASSWD entry\n")
	fmt.Fprintf(out, "  4  privileged  sudo /bin/cat /root/.pivot-token  (SIMULATED boundary)\n")
	fmt.Fprintf(out, "  5  pivot       the token is the only way into /records\n\n")
	fmt.Fprintln(out, "ctrl-c to stop. The sandbox is removed on exit.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	fmt.Fprintln(out, "\nstopping the lab host")
	return nil
}

func hostOf(addr string) string {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	return h
}
