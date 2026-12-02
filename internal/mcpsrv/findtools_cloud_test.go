package mcpsrv

import "testing"

// The cloud tier (item G1+G2) has no methodology catalog node, so its ONLY
// retrieval signal is the synonym table. An operator who asks the obvious
// question in the obvious words must reach the adapter, or the class is
// unreachable over MCP however well the adapter works — the exact way
// authmatrix sat unused for a wave. The corpus is the real arsenal, loaded from
// the generated golden, so this cannot pass against a stale table.
func TestFindToolsReachesTheCloudTier(t *testing.T) {
	reg := arsenalRegistry(t)
	cases := []struct{ intent, want string }{
		{"ssrf that reaches the cloud instance metadata service for credentials", "cloudmeta"},
		{"can i read the ec2 instance role keys through this url parameter", "cloudmeta"},
		{"is the s3 bucket acl public to allusers", "cloudconf"},
		{"does the iam policy have a wildcard action on every resource", "cloudconf"},
	}
	for _, c := range cases {
		got := FindTools(reg, c.intent, 0)
		top := make([]string, 0, 3)
		for i := 0; i < len(got) && i < 3; i++ {
			top = append(top, got[i].Name)
		}
		hit := false
		for _, n := range top {
			if n == c.want {
				hit = true
			}
		}
		if !hit {
			t.Errorf("intent %q: want %q in top 3, got %v", c.intent, c.want, top)
		}
	}
}
