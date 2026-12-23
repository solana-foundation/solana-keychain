import {
    createCloseInstruction,
    deserializeVectorAccount,
    prepare,
    vector as vectorAccount,
} from '@blueshift-gg/vector';
import { getTransferSolInstruction } from '@solana-program/system';
import { createMemorySignerFromPrivateKeyString } from '@solana/keychain-memory';
import { fromLegacyTransactionInstruction } from '@solana/compat';
import { generateMemoryPqcSigner } from '@solana/keychain-pqc';
import {
    type Address,
    appendTransactionMessageInstructions,
    type Base64EncodedWireTransaction,
    createSolanaRpc,
    createTransactionMessage,
    getBase64EncodedWireTransaction,
    getBase64Encoder,
    getSignatureFromTransaction,
    type Instruction,
    lamports,
    pipe,
    setTransactionMessageConfig,
    setTransactionMessageFeePayerSigner,
    setTransactionMessageLifetimeUsingBlockhash,
    type Signature,
    signTransactionMessageWithSigners,
    type TransactionSigner,
} from '@solana/kit';
import { PublicKey } from '@solana/web3.js';
import { config } from 'dotenv';
import { describe, expect, it } from 'vitest';

import { createVectorSigner, type VectorNonceSource } from '../index.js';
import { vectorKey } from '../keys.js';
import { NEVER_EXPIRES } from './fixtures.js';

config();

const FEE_PAYER_KEY = process.env.VECTOR_DEVNET_FEE_PAYER;
const RPC_URL = process.env.SOLANA_RPC_URL ?? 'https://api.devnet.solana.com';
const SYSTEM_PDA_FUNDING = lamports(1_000_000n);
const V1_LIMITS = { computeUnitLimit: 1_400_000, loadedAccountsDataSizeLimit: 64 * 1024 * 1024 };
const TEST_TIMEOUT_MS = 300_000;
const CONFIRMATION_TIMEOUT_MS = 90_000;
const POLL_INTERVAL_MS = 2_000;
const ACCOUNT_POLL_ATTEMPTS = 30;

const rpc = createSolanaRpc(RPC_URL);

const sleep = (ms: number) => new Promise(resolve => setTimeout(resolve, ms));

/** The Vector account's nonce, and the slot the RPC read it at. */
const rpcNonceSource: VectorNonceSource = async (vector, config) => {
    const { context, value } = await rpc
        .getAccountInfo(vector, { commitment: 'confirmed', encoding: 'base64' })
        .send({ abortSignal: config?.abortSignal });
    if (!value) {
        throw new Error('Vector account missing');
    }
    const { nonce } = deserializeVectorAccount(new Uint8Array(getBase64Encoder().encode(value.data[0])));
    return { nonce, slot: context.slot };
};

async function sendWireTransaction(wireTransaction: Base64EncodedWireTransaction): Promise<void> {
    await rpc.sendTransaction(wireTransaction, { encoding: 'base64', preflightCommitment: 'processed' }).send();
}

async function confirmSignature(signature: Signature, wireTransaction: Base64EncodedWireTransaction): Promise<void> {
    const deadline = Date.now() + CONFIRMATION_TIMEOUT_MS;
    while (Date.now() < deadline) {
        const { value } = await rpc.getSignatureStatuses([signature], { searchTransactionHistory: true }).send();
        const status = value[0];
        if (status) {
            if (status.err) {
                throw new Error(`Transaction failed on-chain: ${JSON.stringify(status.err, (_, v) => String(v))}`);
            }
            if (status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized') {
                return;
            }
        }
        // A sent transaction can be dropped and never land, so resend it between polls
        // while its blockhash is still valid.
        await sendWireTransaction(wireTransaction).catch(() => undefined);
        await sleep(POLL_INTERVAL_MS);
    }
    throw new Error(`Timed out waiting for confirmation of ${signature}`);
}

/** Sign `instructions` with every signer they carry and the fee payer, then land them. */
async function payAndLand(feePayer: TransactionSigner, instructions: readonly Instruction[]): Promise<void> {
    const { value: lifetime } = await rpc.getLatestBlockhash().send();
    const transaction = await signTransactionMessageWithSigners(
        pipe(
            createTransactionMessage({ version: 1 }),
            m => setTransactionMessageConfig(V1_LIMITS, m),
            m => setTransactionMessageFeePayerSigner(feePayer, m),
            m => setTransactionMessageLifetimeUsingBlockhash(lifetime, m),
            m => appendTransactionMessageInstructions(instructions, m),
        ),
    );
    const wireTransaction = getBase64EncodedWireTransaction(transaction);
    await sendWireTransaction(wireTransaction);
    await confirmSignature(getSignatureFromTransaction(transaction), wireTransaction);
}

/**
 * Poll the account until `done` accepts its nonce (`undefined` when it is missing), riding
 * out RPC nodes that lag behind a landed transaction.
 */
async function waitForAccount(
    vector: Address,
    done: (nonce: Uint8Array | undefined) => boolean,
): Promise<Uint8Array | undefined> {
    for (let attempt = 0; attempt < ACCOUNT_POLL_ATTEMPTS; attempt++) {
        const nonce = await rpcNonceSource(vector).then(
            state => new Uint8Array(state.nonce),
            () => undefined,
        );
        if (done(nonce)) {
            return nonce;
        }
        await sleep(POLL_INTERVAL_MS);
    }
    throw new Error(`${vector} did not reach the expected state`);
}

describe.each(['MlDsa44', 'Falcon512'] as const)('VectorSigner integration %s', scheme => {
    it.skipIf(!FEE_PAYER_KEY)(
        'transfers from the system PDA, then closes the account',
        async () => {
            const feePayer = await createMemorySignerFromPrivateKeyString(FEE_PAYER_KEY!);
            const payer = feePayer.address;
            const { signer: pqc } = generateMemoryPqcSigner(scheme);
            const account = vectorAccount(vectorKey(pqc.pqcPublicKey())!);
            const signer = await createVectorSigner({ nonceSource: rpcNonceSource, signer: pqc });
            const vector = signer.address;

            await payAndLand(feePayer, [
                ...account.initialize(new PublicKey(payer)).map(fromLegacyTransactionInstruction),
                getTransferSolInstruction({
                    amount: SYSTEM_PDA_FUNDING,
                    destination: signer.systemAddress,
                    source: feePayer,
                }),
            ]);
            const initialNonce = await waitForAccount(vector, nonce => nonce !== undefined);

            await payAndLand(feePayer, [
                getTransferSolInstruction({
                    amount: SYSTEM_PDA_FUNDING,
                    destination: payer,
                    source: signer.systemSigner,
                }),
            ]);
            const nonce = await waitForAccount(
                vector,
                current => current !== undefined && current.some((byte, index) => byte !== initialNonce![index]),
            );

            const close = prepare({
                feePayer: new PublicKey(payer),
                instructions: [createCloseInstruction(account.address, new PublicKey(payer))],
                signers: [account.at(nonce!)],
                validUntil: NEVER_EXPIRES,
            });
            const signature = await pqc.signPqc(close.messages[0]!);
            await payAndLand(
                feePayer,
                close.finish([Uint8Array.from(signature.bytes)]).map(fromLegacyTransactionInstruction),
            );

            expect(await waitForAccount(vector, current => current === undefined)).toBeUndefined();
        },
        TEST_TIMEOUT_MS,
    );
});
