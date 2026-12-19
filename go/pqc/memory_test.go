package pqc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa44"
	"github.com/pornin/go-fn-dsa/fndsa"

	"github.com/solana-foundation/solana-keychain/go/core/v2"
)

var testSeed = bytes.Repeat([]byte{42}, SeedLen)

var sizes = map[Scheme]struct{ secretKey, publicKey, signature int }{
	MLDSA44:   {MLDSA44SecretKeyLen, MLDSA44PublicKeyLen, MLDSA44SignatureLen},
	Falcon512: {Falcon512SecretKeyLen, Falcon512PublicKeyLen, Falcon512SignatureLen},
}

func requireCode(t *testing.T, err error, want core.Code) {
	t.Helper()
	got, ok := core.CodeOf(err)
	if !ok || got != want {
		t.Fatalf("error = %v (code %q), want code %q", err, got, want)
	}
}

func requireDetailContains(t *testing.T, err error, want string) {
	t.Helper()
	var signerError *core.SignerError
	if !errors.As(err, &signerError) || !strings.Contains(signerError.Detail(), want) {
		t.Fatalf("error detail of %v does not contain %q", err, want)
	}
}

func mustSigner(t *testing.T, scheme Scheme, seed []byte) *MemorySigner {
	t.Helper()
	signer, err := NewMemorySignerFromSeed(scheme, seed)
	if err != nil {
		t.Fatal(err)
	}
	return signer
}

func TestSizesMatchLibraries(t *testing.T) {
	for name, got := range map[string][2]int{
		"seed":                  {SeedLen, mldsa44.SeedSize},
		"ML-DSA-44 secret key":  {MLDSA44SecretKeyLen, mldsa44.PrivateKeySize},
		"ML-DSA-44 public key":  {MLDSA44PublicKeyLen, mldsa44.PublicKeySize},
		"ML-DSA-44 signature":   {MLDSA44SignatureLen, mldsa44.SignatureSize},
		"Falcon-512 secret key": {Falcon512SecretKeyLen, fndsa.SigningKeySize(falconLogN)},
		"Falcon-512 public key": {Falcon512PublicKeyLen, fndsa.VerifyingKeySize(falconLogN)},
		"Falcon-512 signature":  {Falcon512SignatureLen, fndsa.SignatureSize(falconLogN)},
	} {
		if got[0] != got[1] {
			t.Errorf("%s: exported size %d, library size %d", name, got[0], got[1])
		}
	}
}

func TestSchemeSelectsBackend(t *testing.T) {
	for _, scheme := range schemes {
		t.Run(scheme.String(), func(t *testing.T) {
			signer := mustSigner(t, scheme, testSeed)
			publicKey := signer.PQCPublicKey()
			signature, err := signer.SignPQC(context.Background(), []byte("msg"))
			if err != nil {
				t.Fatal(err)
			}

			want := sizes[scheme]
			if publicKey.Scheme != scheme || len(publicKey.Bytes) != want.publicKey {
				t.Errorf("public key: scheme %s, %d bytes", publicKey.Scheme, len(publicKey.Bytes))
			}
			if signature.Scheme != scheme || len(signature.Bytes) != want.signature {
				t.Errorf("signature: scheme %s, %d bytes", signature.Scheme, len(signature.Bytes))
			}
			if len(signer.key.secretKey()) != want.secretKey {
				t.Errorf("secret key: %d bytes", len(signer.key.secretKey()))
			}
			if !libraryVerify(t, scheme, publicKey.Bytes, []byte("msg"), signature.Bytes) {
				t.Error("signature does not verify")
			}
		})
	}
}

func TestFalcon512SignatureIsPadded(t *testing.T) {
	signature, err := mustSigner(t, Falcon512, testSeed).SignPQC(context.Background(), []byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	if signature.Bytes[0] != 0x39 {
		t.Errorf("signature header = %#x, want 0x39", signature.Bytes[0])
	}
}

func TestMessageIsSignedAsGiven(t *testing.T) {
	digest := bytes.Repeat([]byte{7}, 32)
	framed := append([]byte("vector:"), digest...)
	for _, scheme := range schemes {
		signer := mustSigner(t, scheme, testSeed)
		signature, err := signer.SignPQC(context.Background(), digest)
		if err != nil {
			t.Fatal(err)
		}
		publicKey := signer.PQCPublicKey().Bytes
		if !libraryVerify(t, scheme, publicKey, digest, signature.Bytes) {
			t.Errorf("%s: signature does not verify over the message it was given", scheme)
		}
		if libraryVerify(t, scheme, publicKey, framed, signature.Bytes) {
			t.Errorf("%s: signature verifies over a framed message", scheme)
		}
		other := mustSigner(t, scheme, bytes.Repeat([]byte{1}, SeedLen)).PQCPublicKey().Bytes
		if libraryVerify(t, scheme, other, digest, signature.Bytes) {
			t.Errorf("%s: signature verifies under another key", scheme)
		}
	}
}

func TestSignaturesAreRandomized(t *testing.T) {
	for _, scheme := range schemes {
		signer := mustSigner(t, scheme, testSeed)
		first, err := signer.SignPQC(context.Background(), []byte("msg"))
		if err != nil {
			t.Fatal(err)
		}
		second, err := signer.SignPQC(context.Background(), []byte("msg"))
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(first.Bytes, second.Bytes) {
			t.Errorf("%s: two signatures of one message are identical", scheme)
		}
	}
}

func TestFromSeedIsDeterministic(t *testing.T) {
	for _, scheme := range schemes {
		same := mustSigner(t, scheme, testSeed).PQCPublicKey().Bytes
		if !bytes.Equal(same, mustSigner(t, scheme, testSeed).PQCPublicKey().Bytes) {
			t.Errorf("%s: one seed gives two keys", scheme)
		}
		if bytes.Equal(same, mustSigner(t, scheme, bytes.Repeat([]byte{1}, SeedLen)).PQCPublicKey().Bytes) {
			t.Errorf("%s: two seeds give one key", scheme)
		}
	}
}

func TestGenerateReturnsItsSeedAndSecretKey(t *testing.T) {
	for _, scheme := range schemes {
		t.Run(scheme.String(), func(t *testing.T) {
			generated, err := GenerateMemorySigner(scheme)
			if err != nil {
				t.Fatal(err)
			}
			want := generated.Signer.PQCPublicKey().Bytes
			if len(generated.Seed) != SeedLen || len(generated.SecretKey) != sizes[scheme].secretKey {
				t.Fatalf("seed %d bytes, secret key %d bytes", len(generated.Seed), len(generated.SecretKey))
			}
			for name, key := range map[string][]byte{"seed": generated.Seed, "secret key": generated.SecretKey} {
				signer, err := NewMemorySignerFromBytes(scheme, key)
				if err != nil {
					t.Fatalf("%s: %v", name, err)
				}
				if !bytes.Equal(signer.PQCPublicKey().Bytes, want) {
					t.Errorf("%s rebuilds a different key", name)
				}
			}

			again, err := GenerateMemorySigner(scheme)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Equal(again.Seed, generated.Seed) {
				t.Error("two generated signers share a seed")
			}
		})
	}
}

func TestWrongLengthsAreRejected(t *testing.T) {
	for _, scheme := range schemes {
		secretKeyLen := sizes[scheme].secretKey
		for _, length := range []int{0, 31, 33, secretKeyLen - 1, secretKeyLen + 1} {
			key := bytes.Repeat([]byte{1}, length)
			_, err := NewMemorySignerFromBytes(scheme, key)
			requireCode(t, err, core.CodeInvalidPrivateKey)
			requireDetailContains(t, err, fmt.Sprintf("got %d", length))

			_, err = NewMemorySignerFromSeed(scheme, key)
			requireCode(t, err, core.CodeInvalidPrivateKey)
		}
		// A full secret key is not a seed.
		_, err := NewMemorySignerFromSeed(scheme, mustSigner(t, scheme, testSeed).key.secretKey())
		requireCode(t, err, core.CodeInvalidPrivateKey)
	}
}

func TestUnknownSchemeIsRejected(t *testing.T) {
	for _, scheme := range []Scheme{0, 3, -1} {
		_, err := NewMemorySignerFromSeed(scheme, testSeed)
		requireCode(t, err, core.CodeConfigError)
		_, err = NewMemorySignerFromBytes(scheme, testSeed)
		requireCode(t, err, core.CodeConfigError)
		_, err = GenerateMemorySigner(scheme)
		requireCode(t, err, core.CodeConfigError)
	}
	if got := Scheme(0).String(); got != "Scheme(0)" {
		t.Errorf("Scheme(0).String() = %q", got)
	}
}

// Every malformed Falcon-512 key is rejected at import; without the check,
// go-fn-dsa loops forever signing with some of them.
func TestMalformedFalcon512KeysAreRejected(t *testing.T) {
	for name, key := range malformedFalcon512Keys(t) {
		if len(key) != Falcon512SecretKeyLen {
			continue // wrong lengths: TestWrongLengthsAreRejected
		}
		t.Run(name, func(t *testing.T) {
			_, err := NewMemorySignerFromBytes(Falcon512, key)
			requireCode(t, err, core.CodeInvalidPrivateKey)
			requireDetailContains(t, err, "invalid Falcon-512 secret key")
		})
	}
}

// An ML-DSA-44 secret key is rho || K || tr || s1 || s2 || t0. A key corrupted
// in tr, the hash of the public key, or in s1 decodes and signs, but its
// signatures do not verify under the public key it encodes.
func TestInconsistentMLDSA44KeyIsRejected(t *testing.T) {
	for name, offset := range map[string]int{"tr": 32 + 32, "s1": 32 + 32 + 64} {
		t.Run(name, func(t *testing.T) {
			key := mustSigner(t, MLDSA44, testSeed).key.secretKey()
			key[offset] ^= 1
			_, err := NewMemorySignerFromBytes(MLDSA44, key)
			requireCode(t, err, core.CodeInvalidPrivateKey)
			requireDetailContains(t, err, "invalid ML-DSA-44 secret key")
		})
	}
}

type brokenKey struct {
	schemeKey
	signError error
}

func (k brokenKey) sign(message []byte, randomized bool) ([]byte, error) {
	if k.signError != nil {
		return nil, k.signError
	}
	signature, err := k.schemeKey.sign(message, randomized)
	signature[len(signature)-1] ^= 1
	return signature, err
}

func TestSignPQCFailures(t *testing.T) {
	for _, scheme := range schemes {
		signer := mustSigner(t, scheme, testSeed)

		canceled, cancel := context.WithCancel(context.Background())
		cancel()
		_, err := signer.SignPQC(canceled, []byte("msg"))
		requireCode(t, err, core.CodeSigningFailed)
		if !errors.Is(err, context.Canceled) {
			t.Errorf("%s: canceled context: %v", scheme, err)
		}

		expired, cancel := context.WithDeadline(context.Background(), time.Unix(1, 0))
		_, err = signer.SignPQC(expired, []byte("msg"))
		cancel()
		requireCode(t, err, core.CodeSigningFailed)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("%s: expired context: %v", scheme, err)
		}

		// A signature that does not verify under the signer's own key is never returned.
		signer.key = brokenKey{schemeKey: signer.key}
		signature, err := signer.SignPQC(context.Background(), []byte("msg"))
		requireCode(t, err, core.CodeSigningFailed)
		if signature.Bytes != nil {
			t.Errorf("%s: a signature came back with the error", scheme)
		}

		cause := errors.New("backend failure")
		signer.key = brokenKey{schemeKey: signer.key, signError: cause}
		_, err = signer.SignPQC(context.Background(), []byte("msg"))
		requireCode(t, err, core.CodeSigningFailed)
		if !errors.Is(err, cause) {
			t.Errorf("%s: the backend error is not wrapped", scheme)
		}
	}
}

func TestPublicKeyBytesAreACopy(t *testing.T) {
	for _, scheme := range schemes {
		signer := mustSigner(t, scheme, testSeed)
		first := signer.PQCPublicKey().Bytes
		want := bytes.Clone(first)
		clear(first)
		if !bytes.Equal(signer.PQCPublicKey().Bytes, want) {
			t.Errorf("%s: writing to the returned public key changed the signer", scheme)
		}
	}
}

// leaksKeyMaterial reports whether rendered holds one of secrets in hex, in
// base64 or as the decimal list that %v prints for a byte slice.
func leaksKeyMaterial(rendered string, secrets [][]byte) bool {
	for _, secret := range secrets {
		for _, form := range []string{
			hex.EncodeToString(secret),
			base64.StdEncoding.EncodeToString(secret),
			strings.Trim(fmt.Sprintf("%d", secret), "[]"), // "1 2 3"
		} {
			if strings.Contains(rendered, form) {
				return true
			}
		}
	}
	return false
}

func TestLoggingAndJSONDoNotLeakSecrets(t *testing.T) {
	for _, scheme := range schemes {
		generated, err := GenerateMemorySigner(scheme)
		if err != nil {
			t.Fatal(err)
		}
		// Nine bytes are a whole number of base64 groups, so the base64 of
		// these prefixes is a substring of the base64 of the full value.
		secrets := [][]byte{generated.Seed[:9], generated.SecretKey[:9]}
		values := []any{generated, &generated, generated.Signer, *generated.Signer}

		handlers := map[string]func(*bytes.Buffer) slog.Handler{
			"JSON": func(out *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(out, nil) },
			"text": func(out *bytes.Buffer) slog.Handler { return slog.NewTextHandler(out, nil) },
		}
		for name, newHandler := range handlers {
			for _, value := range values {
				var out bytes.Buffer
				slog.New(newHandler(&out)).Info("generated", "value", value)
				if leaksKeyMaterial(out.String(), secrets) {
					t.Fatalf("%s: %T logged with the slog %s handler leaks key material", scheme, value, name)
				}
				if !strings.Contains(out.String(), "pqc.MemorySigner{scheme: "+scheme.String()+"}") {
					t.Fatalf("%s: %T logged with the slog %s handler as %s", scheme, value, name, out.String())
				}
			}
		}

		for _, value := range values {
			encoded, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			if string(encoded) != "{}" {
				t.Fatalf("%s: json.Marshal(%T) = %.80s, want {}", scheme, value, encoded)
			}
		}
	}
}

func TestZeroValueSignerDoesNotPanic(t *testing.T) {
	var nilSigner *MemorySigner
	for name, signer := range map[string]*MemorySigner{"zero": {}, "nil": nilSigner} {
		publicKey := signer.PQCPublicKey()
		if publicKey.Scheme != 0 || publicKey.Bytes != nil {
			t.Errorf("%s: public key = %v, want the empty value", name, publicKey)
		}
		signature, err := signer.SignPQC(context.Background(), []byte("msg"))
		requireCode(t, err, core.CodeNotInitialized)
		if signature.Bytes != nil {
			t.Errorf("%s: a signature came back with the error", name)
		}
	}
	if got, want := (MemorySigner{}).String(), "pqc.MemorySigner{scheme: Scheme(0)}"; got != want {
		t.Errorf("String() = %q, want %q", got, want)
	}
}

func TestFormattingDoesNotLeakSecrets(t *testing.T) {
	for _, scheme := range schemes {
		generated, err := GenerateMemorySigner(scheme)
		if err != nil {
			t.Fatal(err)
		}
		secrets := [][]byte{generated.Seed[:8], generated.SecretKey[:8], generated.SecretKey[len(generated.SecretKey)-8:]}

		for _, value := range []any{generated, &generated, generated.Signer, *generated.Signer} {
			for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
				rendered := fmt.Sprintf(verb, value)
				if leaksKeyMaterial(rendered, secrets) {
					t.Fatalf("%s: %T rendered with %s leaks key material", scheme, value, verb)
				}
				if len(rendered) > 200 {
					t.Fatalf("%s: %T rendered with %s is %d bytes long", scheme, value, verb, len(rendered))
				}
			}
		}
		if got, want := generated.Signer.String(), "pqc.MemorySigner{scheme: "+scheme.String()+"}"; got != want {
			t.Errorf("String() = %q, want %q", got, want)
		}
	}
}
