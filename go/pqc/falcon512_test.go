package pqc

import (
	"bytes"
	"strings"
	"testing"
)

func TestFalconPsiIsAPrimitive1024thRootOfUnity(t *testing.T) {
	if got := falconModPow(falconPsi, falconN); got != falconQ-1 {
		t.Fatalf("psi^n = %d, want q-1", got)
	}
}

func TestFalcon512PublicKeyMatchesKeygen(t *testing.T) {
	for _, seedByte := range []byte{1, 42, 200} {
		key, err := falcon512FromSeed(bytes.Repeat([]byte{seedByte}, SeedLen))
		if err != nil {
			t.Fatal(err)
		}
		derived, err := falcon512PublicKey(key.secretKey())
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(derived, key.publicKey()) {
			t.Errorf("seed byte %d: public key derived from the secret key differs from keygen's", seedByte)
		}
	}
}

// malformedFalcon512Keys returns secret keys that decode but are not a short
// NTRU basis. flipped, zeroed and longBasis are ported from the Rust
// falcon512::key_check tests.
func malformedFalcon512Keys(t *testing.T) map[string][]byte {
	t.Helper()
	key, err := falcon512FromSeed(testSeed)
	if err != nil {
		t.Fatal(err)
	}
	valid := key.secretKey()
	gOffset := 1 + falconN*falconSmallBits/8
	capitalFOffset := 1 + 2*falconN*falconSmallBits/8

	flipped := bytes.Clone(valid)
	flipped[100] ^= 1

	zeroed := make([]byte, Falcon512SecretKeyLen)
	zeroed[0] = falconSecretKeyHeader

	// f = 2, g = -1, F = 127: the NTRU equation holds with G = 6081, but the
	// basis is far longer than keygen allows.
	longBasis := bytes.Clone(zeroed)
	longBasis[1] = 2 << 2
	longBasis[gOffset] = 0b111111 << 2
	longBasis[capitalFOffset] = 127

	// A valid, short f and g with F zeroed: only the NTRU equation fails.
	zeroedCapitalF := bytes.Clone(valid)
	clear(zeroedCapitalF[capitalFOffset:])

	wrongHeader := bytes.Clone(valid)
	wrongHeader[0] = falconSecretKeyHeader + 1

	return map[string][]byte{
		"flipped": flipped, "zeroed": zeroed, "longBasis": longBasis,
		"zeroedCapitalF": zeroedCapitalF, "wrongHeader": wrongHeader,
		"truncated": valid[:Falcon512SecretKeyLen-1],
	}
}

// Each check of falcon512PublicKey is the first to reject one of the keys. The
// non-invertible-f check has no case: it only guards the division, and no
// short basis with such an f is known.
func TestFalcon512PublicKeyChecks(t *testing.T) {
	keys := malformedFalcon512Keys(t)
	for name, want := range map[string]string{
		"wrongHeader":    "not a Falcon-512 secret key encoding",
		"truncated":      "not a Falcon-512 secret key encoding",
		"longBasis":      "too long",
		"zeroedCapitalF": "NTRU equation",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := falcon512PublicKey(keys[name])
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("error = %v, want one containing %q", err, want)
			}
		})
	}
}
