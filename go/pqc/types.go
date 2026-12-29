// Package pqc provides experimental in-memory post-quantum signers (ML-DSA-44
// and Falcon-512).
//
// Experimental, unaudited, for testing only. Not for production. The package is
// not covered by the OtterSec audit and may change or disappear without notice.
//
// A [Signer] is independent of core.SolanaSigner: it signs the message exactly
// as given. Domain framing, such as Vector's "vector:" || digest, is the
// caller's job. The package mirrors the Rust memory_pqc feature and the
// TypeScript @solana/keychain-pqc package.
package pqc

import (
	"context"
	"strconv"
)

// Key and signature sizes, in bytes.
const (
	// SeedLen is the keygen seed length of both schemes.
	SeedLen = 32

	MLDSA44SecretKeyLen = 2560
	MLDSA44PublicKeyLen = 1312
	MLDSA44SignatureLen = 2420

	Falcon512SecretKeyLen = 1281
	Falcon512PublicKeyLen = 897
	Falcon512SignatureLen = 666
)

// Scheme identifies a post-quantum signature scheme. The zero value is not a
// valid scheme.
type Scheme int

// The supported schemes.
const (
	// MLDSA44 is ML-DSA-44 (FIPS 204), signed with an empty context.
	MLDSA44 Scheme = iota + 1
	// Falcon512 is the original NIST round-3 Falcon-512 in the padded
	// signature format (header 0x39). It is not FN-DSA (FIPS 206).
	Falcon512
)

// String returns the scheme name used by the Rust and TypeScript packages:
// "MlDsa44" or "Falcon512".
func (s Scheme) String() string {
	switch s {
	case MLDSA44:
		return "MlDsa44"
	case Falcon512:
		return "Falcon512"
	default:
		return "Scheme(" + strconv.Itoa(int(s)) + ")"
	}
}

// PublicKey is a public key tagged with the scheme it belongs to.
type PublicKey struct {
	Scheme Scheme
	// Bytes is the encoded key: 1,312 bytes for ML-DSA-44, 897 bytes for
	// Falcon-512.
	Bytes []byte
}

// Signature is a signature tagged with the scheme that produced it.
type Signature struct {
	Scheme Scheme
	// Bytes is the encoded signature: 2,420 bytes for ML-DSA-44, 666 bytes for
	// Falcon-512.
	Bytes []byte
}

// Signer is an experimental post-quantum signer, independent of
// core.SolanaSigner.
type Signer interface {
	// PQCPublicKey returns the signer's public key. The caller owns the
	// returned bytes.
	PQCPublicKey() PublicKey

	// SignPQC signs message exactly as given; any domain framing is the
	// caller's job. Signatures are randomized, so check one by verifying it,
	// not by comparing bytes. It fails with a core.SignerError carrying
	// core.CodeSigningFailed, or with the context's error when ctx is done.
	SignPQC(ctx context.Context, message []byte) (Signature, error)
}
