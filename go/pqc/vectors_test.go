package pqc

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/pornin/go-fn-dsa/fndsa"

	"github.com/solana-foundation/solana-keychain/go/core/v2"
)

// vectorsDir holds the frozen cross-language vectors that the Rust, TypeScript
// and Go suites share. See its README.md.
//
// The directory is outside this module, so go test does not track it for its
// result cache: after editing a vector, run the tests with -count=1, as CI and
// "just go-test" do.
const vectorsDir = "../../typescript/packages/pqc/src/__tests__/vectors"

var schemes = []Scheme{MLDSA44, Falcon512}

type hexBytes []byte

func (h *hexBytes) UnmarshalJSON(data []byte) error {
	var text string
	if err := json.Unmarshal(data, &text); err != nil {
		return err
	}
	decoded, err := hex.DecodeString(text)
	*h = decoded
	return err
}

type schemeVector struct {
	Seed      hexBytes `json:"seed"`
	SecretKey hexBytes `json:"secretKey"`
	PublicKey hexBytes `json:"publicKey"`
	Signature hexBytes `json:"signature"`
}

type vectors struct {
	Digest    hexBytes     `json:"digest"`
	Message   hexBytes     `json:"message"`
	MLDSA44   schemeVector `json:"mlDsa44"`
	Falcon512 schemeVector `json:"falcon512"`
}

func (v vectors) scheme(scheme Scheme) schemeVector {
	if scheme == MLDSA44 {
		return v.MLDSA44
	}
	return v.Falcon512
}

func loadVectors(t *testing.T, file string) vectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(vectorsDir, file))
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

// libraryVerify checks a signature with the scheme's library directly, without
// going through this package's key types.
func libraryVerify(t *testing.T, scheme Scheme, publicKey, message, signature []byte) bool {
	t.Helper()
	if scheme == Falcon512 {
		return fndsa.Verify(publicKey, fndsa.DOMAIN_NONE, originalFalcon, message, signature)
	}
	var key mldsa44.PublicKey
	if err := key.UnmarshalBinary(publicKey); err != nil {
		t.Fatal(err)
	}
	return mldsa44.Verify(&key, message, nil, signature)
}

func TestVectors(t *testing.T) {
	for _, file := range []string{"rust.json", "typescript.json", "go.json"} {
		t.Run(file, func(t *testing.T) {
			v := loadVectors(t, file)

			if !bytes.Equal(v.Digest, bytes.Repeat([]byte{7}, 32)) {
				t.Fatalf("digest = %x, want 32 bytes of 7", v.Digest)
			}
			if !bytes.Equal(v.Message, append([]byte("vector:"), v.Digest...)) {
				t.Fatalf(`message = %x, want "vector:" || digest`, v.Message)
			}

			for _, scheme := range schemes {
				t.Run(scheme.String(), func(t *testing.T) {
					want := v.scheme(scheme)
					altered := bytes.Clone(v.Message)
					altered[len(altered)-1] ^= 1

					if !libraryVerify(t, scheme, want.PublicKey, v.Message, want.Signature) {
						t.Error("frozen signature does not verify over the message")
					}
					if libraryVerify(t, scheme, want.PublicKey, v.Digest, want.Signature) {
						t.Error("frozen signature verifies over the bare digest")
					}
					if libraryVerify(t, scheme, want.PublicKey, altered, want.Signature) {
						t.Error("frozen signature verifies over an altered message")
					}

					signer, err := NewMemorySignerFromBytes(scheme, want.SecretKey)
					if err != nil {
						t.Fatalf("import secret key: %v", err)
					}
					got := signer.PQCPublicKey()
					if got.Scheme != scheme || !bytes.Equal(got.Bytes, want.PublicKey) {
						t.Errorf("imported secret key gives a different public key")
					}
					signature, err := signer.SignPQC(context.Background(), v.Message)
					if err != nil {
						t.Fatal(err)
					}
					if !libraryVerify(t, scheme, want.PublicKey, v.Message, signature.Bytes) {
						t.Error("signature of the imported key does not verify under the frozen public key")
					}
				})
			}
		})
	}
}

// requireSeedDerives checks that seed expands to exactly the frozen key pair.
func requireSeedDerives(t *testing.T, scheme Scheme, want schemeVector) {
	t.Helper()
	for name, create := range map[string]func(Scheme, []byte) (*MemorySigner, error){
		"FromSeed":  NewMemorySignerFromSeed,
		"FromBytes": NewMemorySignerFromBytes,
	} {
		signer, err := create(scheme, want.Seed)
		if err != nil {
			t.Fatalf("%s %s: %v", scheme, name, err)
		}
		if !bytes.Equal(signer.PQCPublicKey().Bytes, want.PublicKey) {
			t.Errorf("%s %s: seed derives a different public key", scheme, name)
		}
		if !bytes.Equal(signer.key.secretKey(), want.SecretKey) {
			t.Errorf("%s %s: seed derives a different secret key", scheme, name)
		}
	}
}

func TestVectorSeeds(t *testing.T) {
	rust, typescript, goVectors := loadVectors(t, "rust.json"), loadVectors(t, "typescript.json"), loadVectors(t, "go.json")

	t.Run("Rust seeds derive the Rust keys", func(t *testing.T) {
		requireSeedDerives(t, MLDSA44, rust.MLDSA44)
		requireSeedDerives(t, Falcon512, rust.Falcon512)
	})

	t.Run("Go seeds still derive the frozen Go keys", func(t *testing.T) {
		requireSeedDerives(t, MLDSA44, goVectors.MLDSA44)
		requireSeedDerives(t, Falcon512, goVectors.Falcon512)
	})

	t.Run("TypeScript ML-DSA-44 seed derives the TypeScript key", func(t *testing.T) {
		requireSeedDerives(t, MLDSA44, typescript.MLDSA44)
	})

	t.Run("TypeScript Falcon-512 seed is rejected as not portable", func(t *testing.T) {
		if len(typescript.Falcon512.Seed) != nobleFalcon512SeedLen {
			t.Fatalf("seed is %d bytes, want %d", len(typescript.Falcon512.Seed), nobleFalcon512SeedLen)
		}
		for _, create := range []func(Scheme, []byte) (*MemorySigner, error){NewMemorySignerFromSeed, NewMemorySignerFromBytes} {
			_, err := create(Falcon512, typescript.Falcon512.Seed)
			requireCode(t, err, core.CodeInvalidPrivateKey)
			requireDetailContains(t, err, "not portable")
		}
	})

	t.Run("Go and Rust share seeds and keys, TypeScript shares only ML-DSA-44", func(t *testing.T) {
		for _, scheme := range schemes {
			g, r := goVectors.scheme(scheme), rust.scheme(scheme)
			if !bytes.Equal(g.Seed, r.Seed) || !bytes.Equal(g.PublicKey, r.PublicKey) || !bytes.Equal(g.SecretKey, r.SecretKey) {
				t.Errorf("%s: Go and Rust vectors disagree on the key", scheme)
			}
			if bytes.Equal(g.Signature, r.Signature) {
				t.Errorf("%s: Go signature was copied from the Rust vector", scheme)
			}
		}
		if !bytes.Equal(goVectors.MLDSA44.PublicKey, typescript.MLDSA44.PublicKey) {
			t.Error("ML-DSA-44: Go and TypeScript vectors disagree on the key")
		}
		if bytes.Equal(goVectors.Falcon512.PublicKey, typescript.Falcon512.PublicKey) {
			t.Error("Falcon-512: Go and TypeScript vectors unexpectedly share a key")
		}
	})
}
