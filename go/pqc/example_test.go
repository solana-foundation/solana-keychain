package pqc_test

import (
	"context"
	"fmt"

	"github.com/solana-foundation/solana-keychain/go/pqc"
)

func Example() {
	// Generate a key. The seed and the full secret key are returned once, for
	// the caller to store.
	generated, err := pqc.GenerateMemorySigner(pqc.Falcon512)
	if err != nil {
		panic(err)
	}

	// Restore it later from the seed or from the full secret key.
	signer, err := pqc.NewMemorySignerFromBytes(pqc.Falcon512, generated.SecretKey)
	if err != nil {
		panic(err)
	}

	// The caller frames the message; the signer signs the bytes as given.
	digest := make([]byte, 32)
	signature, err := signer.SignPQC(context.Background(), append([]byte("vector:"), digest...))
	if err != nil {
		panic(err)
	}

	fmt.Println(signature.Scheme, len(signature.Bytes), len(signer.PQCPublicKey().Bytes))
	// Output: Falcon512 666 897
}
