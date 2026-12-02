package secretscan

import (
	"strings"
	"testing"
)

// MineText is the half of this package other adapters call, so it has to make
// the same judgements Execute does over bytes it did not fetch itself.
func TestMineTextClassifiesAndRedacts(t *testing.T) {
	// A Dockerfile history block of the shape registryscan pulls out of an
	// image layer.
	const layer = "# Dockerfile history for billing/worker:1.4.2\n" +
		"ENV NORTHWIND_DB_PASSWORD=layer-secret-canary-8a1c\n" +
		// Split literal: see registryscan_test.go. Go folds it back.
		"ENV STRIPE=sk_live" + "_51ABCDEFghijklmnopqrstuvwx\n" +
		"RUN /usr/local/bin/entrypoint.sh\n"

	hits := MineText(layer)
	if len(hits) == 0 {
		t.Fatal("MineText found nothing in a layer that leaks two credentials")
	}
	var sawPassword, sawStripe bool
	for _, h := range hits {
		if strings.Contains(h.Match, "layer-secret-canary-8a1c") {
			sawPassword = true
			if h.Redacted == "" || strings.Contains(h.Redacted, "layer-secret-canary-8a1c") {
				t.Errorf("Redacted must not reveal the value, got %q", h.Redacted)
			}
			if strings.Contains(h.Confirmation, "layer-secret-canary-8a1c") {
				t.Errorf("the confirmation string must never carry the secret: %q", h.Confirmation)
			}
		}
		if h.Pattern == "Stripe secret key" {
			sawStripe = true
			if !h.Confirmed {
				t.Error("a well-formed Stripe key should be format-validated")
			}
		}
		if h.Title == "" || h.Severity.String() == "" {
			t.Errorf("hit %+v is missing its classification", h)
		}
	}
	if !sawPassword {
		t.Error("the ENV password assignment was not matched")
	}
	if !sawStripe {
		t.Error("the Stripe key was not matched")
	}
}

// The negative: ordinary build output is not a credential.
func TestMineTextIsQuietOnCleanText(t *testing.T) {
	const clean = "# Dockerfile history for app/web:2.0\nRUN apk add --no-cache curl ca-certificates\nCMD [\"/app/server\"]\n"
	if hits := MineText(clean); len(hits) != 0 {
		t.Errorf("clean build output must yield no hits, got %+v", hits)
	}
	if hits := MineText(""); len(hits) != 0 {
		t.Errorf("empty input must yield no hits, got %+v", hits)
	}
}

// MineText dedupes the same match the way Execute does, so a layer that repeats
// a line does not become N findings.
func TestMineTextDedupes(t *testing.T) {
	line := "ENV API_TOKEN=Zx91kQpL72VnBw48TsRe\n"
	one := MineText(line)
	many := MineText(strings.Repeat(line, 10))
	if len(many) != len(one) {
		t.Errorf("a repeated line yielded %d hits vs %d for one occurrence", len(many), len(one))
	}
}
