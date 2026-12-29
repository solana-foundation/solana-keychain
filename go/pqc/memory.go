package pqc

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"

	"github.com/solana-foundation/solana-keychain/go/core/v2"
)

// nobleFalcon512SeedLen is the Falcon-512 seed length of the TypeScript
// package's backend, @noble/post-quantum.
const nobleFalcon512SeedLen = 48

// consistencyProbe is the message an imported secret key must sign for its own
// public key.
var consistencyProbe = make([]byte, 32)

// schemeKey is one scheme's key pair.
type schemeKey interface {
	publicKey() []byte
	secretKey() []byte
	// sign signs message. randomized asks for a hedged signature where the
	// scheme has a deterministic variant too.
	sign(message []byte, randomized bool) ([]byte, error)
	verify(message, signature []byte) bool
}

type backend struct {
	label         string
	secretKeyLen  int
	fromSeed      func(seed []byte) (schemeKey, error)
	fromSecretKey func(secretKey []byte) (schemeKey, error)
}

func backendFor(scheme Scheme) (backend, error) {
	switch scheme {
	case MLDSA44:
		return backend{"ML-DSA-44", MLDSA44SecretKeyLen, mldsa44FromSeed, mldsa44FromSecretKey}, nil
	case Falcon512:
		return backend{"Falcon-512", Falcon512SecretKeyLen, falcon512FromSeed, falcon512FromSecretKey}, nil
	default:
		return backend{}, core.NewSignerError(core.CodeConfigError, "unsupported PQC scheme")
	}
}

// foreignLengthNote explains a key length that another implementation uses,
// for the detail of a wrong-length error.
func foreignLengthNote(scheme Scheme, length int) string {
	if scheme == Falcon512 && length == nobleFalcon512SeedLen {
		return ". The 48-byte Falcon-512 seed of @solana/keychain-pqc is not portable: import the 1,281-byte secret key instead"
	}
	return ""
}

// MemorySigner is an in-memory post-quantum [Signer]. The key is held in
// process memory and cannot be wiped: treat the whole process memory as
// sensitive.
//
// Create one with [GenerateMemorySigner], [NewMemorySignerFromSeed] or
// [NewMemorySignerFromBytes]. The zero value holds no key: it reports an empty
// [PublicKey], and [MemorySigner.SignPQC] fails with core.CodeNotInitialized.
//
// Experimental and unaudited: for testing only.
type MemorySigner struct {
	scheme Scheme
	label  string
	key    schemeKey
}

// Ensure MemorySigner satisfies the Signer contract at compile time.
var _ Signer = (*MemorySigner)(nil)

// GeneratedMemorySigner is what [GenerateMemorySigner] hands back once, for the
// caller to store.
//
// Seed and SecretKey are left out when the value is printed with fmt, logged
// with log/slog or encoded with encoding/json. Any other encoder that reads
// exported fields, such as encoding/gob, still writes them, and so does
// printing or encoding the two fields themselves.
type GeneratedMemorySigner struct {
	Signer *MemorySigner `json:"-"`
	// Seed is the 32-byte keygen seed. A Falcon-512 seed expands to the same
	// key in the Rust crate, but not in the TypeScript package.
	Seed []byte `json:"-"`
	// SecretKey is the scheme's full secret key: the format that imports into
	// every implementation.
	SecretKey []byte `json:"-"`
}

// Ensure both types redact themselves in log/slog at compile time.
var (
	_ slog.LogValuer = GeneratedMemorySigner{}
	_ slog.LogValuer = MemorySigner{}
)

// String renders the value without the seed and the secret key, which fmt's
// reflective struct printing would dump otherwise.
func (g GeneratedMemorySigner) String() string {
	signer := "pqc.MemorySigner(nil)"
	if g.Signer != nil {
		signer = g.Signer.String()
	}
	return "pqc.GeneratedMemorySigner{" + signer + ", seed: [REDACTED], secretKey: [REDACTED]}"
}

// GoString mirrors String so %#v cannot leak secrets either.
func (g GeneratedMemorySigner) GoString() string { return g.String() }

// LogValue makes log/slog record the redacted String form. Without it, slog's
// JSON handler would encode the exported Seed and SecretKey fields.
func (g GeneratedMemorySigner) LogValue() slog.Value { return slog.StringValue(g.String()) }

// GenerateMemorySigner generates a fresh in-memory signer for scheme. The seed
// and the full secret key are returned once, for the caller to store.
//
// It fails with a core.SignerError carrying core.CodeConfigError for an unknown
// scheme.
func GenerateMemorySigner(scheme Scheme) (GeneratedMemorySigner, error) {
	seed := make([]byte, SeedLen)
	// rand.Read never returns an error: it crashes the program when the system
	// random source fails.
	_, _ = rand.Read(seed)
	signer, err := NewMemorySignerFromSeed(scheme, seed)
	if err != nil {
		return GeneratedMemorySigner{}, err
	}
	return GeneratedMemorySigner{Signer: signer, Seed: seed, SecretKey: signer.key.secretKey()}, nil
}

// NewMemorySignerFromSeed creates an in-memory signer from a 32-byte keygen
// seed.
//
// An ML-DSA-44 seed is the FIPS 204 seed and derives the same key everywhere. A
// Falcon-512 seed derives the same key as the Rust solana-keychain crate, but
// not as the TypeScript @solana/keychain-pqc package, whose 48-byte seed is
// rejected here: move a key to or from it as its 1,281-byte secret key through
// [NewMemorySignerFromBytes].
//
// It fails with a core.SignerError carrying core.CodeInvalidPrivateKey when the
// seed has the wrong length, or core.CodeConfigError for an unknown scheme.
func NewMemorySignerFromSeed(scheme Scheme, seed []byte) (*MemorySigner, error) {
	b, err := backendFor(scheme)
	if err != nil {
		return nil, err
	}
	if len(seed) != SeedLen {
		return nil, core.NewSignerError(core.CodeInvalidPrivateKey, fmt.Sprintf(
			"%s seed must be %d bytes, got %d%s", b.label, SeedLen, len(seed), foreignLengthNote(scheme, len(seed))))
	}
	key, err := b.fromSeed(seed)
	if err != nil {
		return nil, core.WrapSignerError(core.CodeInvalidPrivateKey, "invalid "+b.label+" seed", err)
	}
	return &MemorySigner{scheme: scheme, label: b.label, key: key}, nil
}

// NewMemorySignerFromBytes creates an in-memory signer from a 32-byte keygen
// seed or from the scheme's full secret key (2,560 bytes for ML-DSA-44, 1,281
// bytes for Falcon-512).
//
// An imported secret key is checked before use: it must sign a probe message,
// and the signature must verify under the key's own public key. The ML-DSA-44
// check is not complete: a key corrupted only in its t0 part can pass, and is
// then caught by [MemorySigner.SignPQC], which verifies every signature.
//
// It fails with a core.SignerError carrying core.CodeInvalidPrivateKey when the
// bytes are neither a seed nor a valid secret key for scheme, or
// core.CodeConfigError for an unknown scheme.
func NewMemorySignerFromBytes(scheme Scheme, key []byte) (*MemorySigner, error) {
	b, err := backendFor(scheme)
	if err != nil {
		return nil, err
	}
	if len(key) == SeedLen {
		return NewMemorySignerFromSeed(scheme, key)
	}
	if len(key) != b.secretKeyLen {
		return nil, core.NewSignerError(core.CodeInvalidPrivateKey, fmt.Sprintf(
			"%s key must be %d or %d bytes, got %d%s", b.label, SeedLen, b.secretKeyLen, len(key), foreignLengthNote(scheme, len(key))))
	}
	// The backend's own error is kept out of the detail and reachable only
	// through errors.Unwrap: it describes why the key was rejected.
	imported, err := b.fromSecretKey(key)
	if err != nil {
		return nil, core.WrapSignerError(core.CodeInvalidPrivateKey, "invalid "+b.label+" secret key", err)
	}
	probe, err := imported.sign(consistencyProbe, false)
	if err != nil {
		return nil, core.WrapSignerError(core.CodeInvalidPrivateKey, "invalid "+b.label+" secret key", err)
	}
	if !imported.verify(consistencyProbe, probe) {
		return nil, core.NewSignerError(core.CodeInvalidPrivateKey, "invalid "+b.label+" secret key")
	}
	return &MemorySigner{scheme: scheme, label: b.label, key: imported}, nil
}

// PQCPublicKey returns the signer's public key. It is the empty [PublicKey]
// for a signer that did not come from one of the constructors.
func (s *MemorySigner) PQCPublicKey() PublicKey {
	if s == nil || s.key == nil {
		return PublicKey{}
	}
	return PublicKey{Scheme: s.scheme, Bytes: s.key.publicKey()}
}

// SignPQC signs message exactly as given. The signature is returned only after
// it verifies under the signer's own public key, which is how a corrupted key
// that passed import shows up.
//
// Every error is a core.SignerError. It carries core.CodeNotInitialized when
// the signer did not come from one of the constructors, and
// core.CodeSigningFailed otherwise. When ctx is done before signing starts, the
// error wraps the context's error, so errors.Is matches context.Canceled and
// context.DeadlineExceeded.
func (s *MemorySigner) SignPQC(ctx context.Context, message []byte) (Signature, error) {
	if s == nil || s.key == nil {
		return Signature{}, core.NewSignerError(core.CodeNotInitialized, "PQC memory signer is not initialized")
	}
	if err := ctx.Err(); err != nil {
		return Signature{}, core.WrapSignerError(core.CodeSigningFailed, s.label+" signing canceled", err)
	}
	signature, err := s.key.sign(message, true)
	if err != nil {
		return Signature{}, core.WrapSignerError(core.CodeSigningFailed, s.label+" signing failed", err)
	}
	if !s.key.verify(message, signature) {
		return Signature{}, core.NewSignerError(core.CodeSigningFailed, s.label+" signing failed")
	}
	return Signature{Scheme: s.scheme, Bytes: signature}, nil
}

// String renders the signer without any secret material, which fmt's
// reflective struct printing would dump otherwise.
func (s MemorySigner) String() string {
	return "pqc.MemorySigner{scheme: " + s.scheme.String() + "}"
}

// GoString mirrors String so %#v cannot leak secrets either.
func (s MemorySigner) GoString() string { return s.String() }

// LogValue makes log/slog record the redacted String form.
func (s MemorySigner) LogValue() slog.Value { return slog.StringValue(s.String()) }
