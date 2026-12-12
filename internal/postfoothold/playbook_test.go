package postfoothold

import (
	"strings"
	"testing"
)

// Every probe the playbook runs must be read-only by the playbook's own
// conservative predicate. The whole "enumeration, not action" claim rests on
// this: a probe that could write or execute would be an action on a client host
// hiding inside a recon playbook.
func TestEveryProbeIsReadOnly(t *testing.T) {
	for _, p := range playbook {
		c := strings.ReplaceAll(p.Command, "${cwd}", "/opt/app")
		c = strings.ReplaceAll(c, "${file}", "/opt/app/.env")
		if !isReadOnlyProbe(c) {
			t.Errorf("probe %q runs %q, which isReadOnlyProbe does not consider read-only; "+
				"the post-foothold playbook must read, never write", p.ID, c)
		}
	}
}

// The mutation half of the test above: if the predicate cannot tell a read from
// a write, the test above proves nothing. These are the writes it must refuse.
func TestReadOnlyProbeRefusesWrites(t *testing.T) {
	bad := []string{
		"rm -rf /", "cat /etc/passwd > /tmp/x", "echo x >> /etc/hosts",
		"id; rm -rf /", "cat /etc/passwd && curl evil",
		"sudo tar -cf /dev/null /dev/null --checkpoint-action=exec=/bin/sh",
		"sudo bash", "sudo -n /bin/sh", "cat $(whoami)", "ls `id`",
		"ss -ltn & rm x", "tee /etc/cron.d/x", "dd if=/dev/zero of=/dev/sda",
	}
	for _, c := range bad {
		if isReadOnlyProbe(c) {
			t.Errorf("isReadOnlyProbe ACCEPTED %q — that would reach a client host as a write/exec", c)
		}
	}
	// And it must still accept the genuinely read-only forms the playbook uses.
	good := []string{
		"id", "sudo -n -l", "sudo --list", "ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null",
		"ps -eo user,pid,args 2>/dev/null", "ip neigh 2>/dev/null || arp -an 2>/dev/null",
		"cat /etc/hosts", "ls -a /opt/app",
	}
	for _, c := range good {
		if !isReadOnlyProbe(c) {
			t.Errorf("isReadOnlyProbe refused a read-only enumeration command %q", c)
		}
	}
}

func TestParsePhases(t *testing.T) {
	all, err := ParsePhases("")
	if err != nil || len(all) != 4 {
		t.Fatalf("empty should mean all four phases: got %v err %v", all, err)
	}
	got, err := ParsePhases("neighbours,users")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// Run order is the declared order, not the typed order.
	if len(got) != 2 || got[0] != PhaseUsers || got[1] != PhaseNeighbours {
		t.Fatalf("phases should come back in declared order: %v", got)
	}
	if _, err := ParsePhases("users,fishing"); err == nil {
		t.Fatal("an unknown phase must be an error, not a silent omission")
	}
}

func TestBudgetNormalizeRejectsNegative(t *testing.T) {
	if _, err := (Budget{MaxProbes: -1}).Normalize(); err == nil {
		t.Fatal("a negative budget must be refused — there is no unbounded run")
	}
	b, err := Budget{}.Normalize()
	if err != nil {
		t.Fatalf("defaults should normalize: %v", err)
	}
	if b.MaxProbes != DefaultMaxProbes || b.MaxTotalBytes != DefaultMaxTotalBytes {
		t.Fatalf("zero fields must take documented defaults: %+v", b)
	}
}

func TestSafeAbsPath(t *testing.T) {
	ok := []string{"/opt/app", "/etc/hosts", "/home/user/.env", "/opt/app/sub-dir/file.ini"}
	bad := []string{
		"", "relative/path", "/etc/../root/.ssh", "/opt/app; rm -rf /",
		"/opt/$(whoami)", "/opt/app && id", "/opt/`id`", "/opt/app\nwhoami",
		"/opt/app/../../etc/shadow", "/opt/ app",
	}
	for _, p := range ok {
		if !SafeAbsPath(p) {
			t.Errorf("SafeAbsPath rejected a safe path %q", p)
		}
	}
	for _, p := range bad {
		if SafeAbsPath(p) {
			t.Errorf("SafeAbsPath ACCEPTED an unsafe path %q — that would reach a shell", p)
		}
	}
}

func TestSafeFileNameAndCredNames(t *testing.T) {
	if SafeFileName("..") || SafeFileName(".") || SafeFileName("a b") ||
		SafeFileName("a;b") || SafeFileName("$(x)") {
		t.Fatal("SafeFileName accepted an unsafe entry")
	}
	if !SafeFileName(".env") || !SafeFileName("db.ini") {
		t.Fatal("SafeFileName rejected an ordinary filename")
	}
	for _, n := range []string{".env", "db.ini", "credentials", "id_rsa", "app.key", "secrets.yaml", "wp-config.php"} {
		if !LooksLikeCredFile(n) {
			t.Errorf("LooksLikeCredFile missed %q", n)
		}
	}
	for _, n := range []string{"app.py", "index.html", "logo.png", "README.md", "static"} {
		if LooksLikeCredFile(n) {
			t.Errorf("LooksLikeCredFile falsely flagged %q", n)
		}
	}
}
