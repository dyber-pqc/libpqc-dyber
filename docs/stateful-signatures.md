# Stateful signatures: LMS and XMSS

LMS (RFC 8554) and XMSS (RFC 8391) are hash-based signature schemes whose
security rests only on the hash function. They are also **stateful**. A key
pair is a Merkle tree of one-time signature (OTS) keys, and the secret key
holds a counter: the index of the next unused OTS key. Every signature must
use a new index.

**If two messages are ever signed with the same index, anyone who sees both
signatures can forge signatures.** No other mistake in using this library
breaks security as completely, and nothing in a signature or the public key
can detect it afterwards. NIST SP 800-208 (Section 1.2, "The Importance of
the Proper Maintenance of State", and Section 9.1, "One-Time Signature Key
Reuse") describes the problem.

This page covers the two APIs that libpqc-dyber offers for these schemes,
and what each one leaves to you.

| Parameter set | `pqc_sig_new()` name | Signatures per key |
|---|---|---|
| LMS, SHA-256, M32, H10 / H15 / H20 / H25, LM-OTS W8 | `LMS-SHA256-H10` ... `LMS-SHA256-H25` | 2^10 ... 2^25 |
| XMSS-SHA2_10_256 / 16 / 20 | `XMSS-SHA2-10-256` ... `XMSS-SHA2-20-256` | 2^10, 2^16, 2^20 |

## How index reuse happens

The secret key has to be stored somewhere: a file, a database, a secrets
manager. Signing advances the index in memory, and the stored copy has to
follow. An index is reused when the stored key falls behind a signature
that has already been released:

- **Crash after signing, before saving.** The process signs, returns the
  signature, and crashes, or loses power, before the advanced key reaches
  the disk. On restart it loads the old key and signs again with the same
  index. Writing to a file is not enough: the operating system may cache
  the write for seconds before it reaches the disk (SP 800-208, 9.1).
- **Two signers with one key.** Two processes, threads, containers or
  machines load the same stored key. Both start from the same index.
- **Restoring old state.** A backup, a filesystem or VM snapshot, a
  container image, or a disk clone holding an older key is restored or
  started.

## The reserve-then-sign API (recommended)

`PQC_SIG_STATEFUL` (in `include/pqc/sig.h`) holds the secret key and a
persist callback that you supply. It removes the first failure entirely and
makes the ordering automatic:

1. Before it signs with an index that is not yet reserved, the context asks
   your callback to store a copy of the key whose index is **past** a range
   of `reserve_batch` indices.
2. Only once the callback returns 0 does the context sign, and only with
   indices inside that range.
3. When the range is used up, it goes back to step 1.

So the stored key is always ahead of every signature that has left the
library. If the process dies at any point, the key that is loaded next
starts after everything that may have been signed. The indices that were
reserved but not used are lost, never reused.

SP 800-208, Section 8.1, states the same rule for cryptographic modules:
store the incremented index in non-volatile storage before exporting a
signature.

```c
#include "pqc/pqc.h"

/* Store the key durably; return 0 only once it is on the disk. */
static int persist(void *user_data, const uint8_t *sk, size_t sk_len)
{
    return write_file_durable((const char *)user_data, sk, sk_len);
}

PQC_SIG_STATEFUL *ctx = NULL;
pqc_status_t rc = pqc_sig_stateful_new(&ctx, PQC_SIG_LMS_SHA256_H10,
                                       stored_sk, stored_sk_len,
                                       persist, (void *)"signer.key",
                                       16 /* reserve_batch */);
/* rc: PQC_ERROR_INVALID_KEY if stored_sk is not an LMS-SHA256-H10 key */

uint8_t *sig = malloc(pqc_sig_max_signature_size(pqc_sig_stateful_sig(ctx)));
size_t sig_len;
rc = pqc_sig_stateful_sign(ctx, sig, &sig_len, msg, msg_len);
switch (rc) {
case PQC_OK:                         /* release sig */            break;
case PQC_ERROR_STATE_PERSIST_FAILED: /* nothing signed; retry */  break;
case PQC_ERROR_STATE_EXHAUSTED:      /* key used up; new key */   break;
default:                             /* other error */            break;
}

printf("%llu signatures left\n",
       (unsigned long long)pqc_sig_stateful_remaining(ctx));
pqc_sig_stateful_free(ctx);   /* wipes the context's copy of the key */
```

### Functions

| Function | Purpose |
|---|---|
| `pqc_sig_stateful_new(&ctx, alg, sk, sk_len, persist, user_data, reserve_batch)` | Create a context from the key as last stored. Copies the key, and checks that it belongs to `alg` and that its index is in range. Reserves nothing. |
| `pqc_sig_stateful_sign(ctx, sig, &sig_len, msg, msg_len)` | Sign with the next reserved index, reserving `min(reserve_batch, remaining)` more first if none is left. |
| `pqc_sig_stateful_reserve(ctx, n)` | Make sure at least `n` signatures are reserved, now. Use it to pay for the write before a burst, or to find out early that the key is nearly used up. |
| `pqc_sig_stateful_remaining(ctx)` | Signatures the key can still make, reserved or not. |
| `pqc_sig_stateful_reserved(ctx)` | Signatures available without another call to the callback. |
| `pqc_sig_stateful_sig(ctx)` | The algorithm's `PQC_SIG`, for sizes and `pqc_sig_verify()`. |
| `pqc_sig_stateful_free(ctx)` | Wipe and free. |
| `pqc_sig_signatures_remaining(sig, sk, &n)` | Signatures left in a stored key, without a context. |

### Errors

| Status | Meaning | Index consumed? |
|---|---|---|
| `PQC_ERROR_STATE_PERSIST_FAILED` | A reservation was needed and the callback returned non-zero. No signature was made, and the reservation is unchanged. Calling again is safe (see below). | No |
| `PQC_ERROR_STATE_EXHAUSTED` | Every index has been used (from `sign`), or fewer than `n` remain (from `reserve`, which then reserves nothing). The callback is not called. | No |
| `PQC_ERROR_INVALID_KEY` | From `new`: the key is for another parameter set, or its index is past the end. | - |
| `PQC_ERROR_INVALID_ARGUMENT` | NULL pointer, wrong key length, `reserve_batch` or `n` of 0. | No |
| any other error from signing | The signature buffer is wiped. The index **is** consumed: part of a one-time signature may already have been computed with it, so it must not be offered to another message. It is inside the stored reservation, so skipping it is safe. | Yes |

Retrying after `PQC_ERROR_STATE_PERSIST_FAILED` is safe, even if the
failed call did write the new key (for example, the write succeeded and
the directory sync then failed). Every key the context hands to the
callback has a higher index than any it handed over before, and the context
only signs below an index the callback has confirmed. So a failed, repeated
or half-reported write can leave the stored index further ahead than
necessary, never behind.

### Writing the persist callback

The callback receives the full secret key, with its index set to the end of
the new reservation. It must:

- **Replace the stored key atomically.** A crash during the write must leave
  either the old key or the new one, never a mix of both. For files, write
  a temporary file, then rename it over the old one.
- **Make the write durable before returning 0.** On POSIX: `fsync()` the
  temporary file before the rename, then `fsync()` the directory after it,
  so the rename itself is on the disk. On Windows: `FlushFileBuffers()` the
  temporary file, then `MoveFileEx(..., MOVEFILE_REPLACE_EXISTING |
  MOVEFILE_WRITE_THROUGH)`. For a database, commit a transaction with
  synchronous commit enabled.
- **Return non-zero on any failure.** Do not return 0 for a write that may
  not have reached storage.
- **Protect the key.** The buffer holds the secret key; it is valid only
  during the call and is wiped afterwards. Store it with the same care as
  any private key (file mode `0600`, encryption at rest if you have it).
- **Not call back into the context.**

[`docs/examples/stateful_sign_file.c`](examples/stateful_sign_file.c) is a
complete program that does all of this for a key file on POSIX and Windows,
and holds a lock so that a second process cannot load the same key. CTest
builds it and runs its self-test (`test_sig_stateful_example`).

### Choosing `reserve_batch`

| `reserve_batch` | Writes | Lost on a crash or restart |
|---|---|---|
| 1 | one per signature | none |
| k | one per k signatures | up to k - 1 |

The context does not hand back unused indices when it is freed: writing a
lower index would be safe only if nothing else could have signed in
between, which the library cannot know. Every time a context is created
and freed, the rest of its reservation is lost. A program that signs once
per run, such as a command-line tool, should use 1. A long-running signer
can use a larger batch and call `pqc_sig_stateful_reserve()` at startup.

For scale: an H10 key has only 1024 signatures. A batch of 64 that is
abandoned at every restart uses the key up after 16 restarts.

## What the library cannot protect against

The context keeps the stored key ahead of the signatures *it* releases. It
cannot know about other copies of the key. You must make sure that:

- **Only one signer uses a stored key at a time.** Hold an exclusive lock
  on it for as long as a context exists (the example uses `fcntl()` on
  POSIX and an unshared handle on Windows). Do not share a key between
  machines. If you need several signers, give each its own key pair. HSS
  and XMSS^MT, which SP 800-208 Section 7 describes for this, are not
  implemented by libpqc-dyber.
- **Old copies of the key are never used.** Exclude the key from backups,
  snapshots and images that could be restored, or make sure a restore can
  never bring an old key back into use. A backup of the secret key is a
  copy of the state.
- **Storage keeps its promises.** If the disk, filesystem or storage
  service acknowledges writes that it has not made durable, no software can
  prevent reuse.
- **A context is used by one thread at a time.** Contexts are not
  thread-safe. Serialize calls on a context with a mutex.

### Hardware modules and SP 800-208 conformance

SP 800-208 Section 8.1 allows LMS and XMSS key generation and signing to be
validated only in hardware cryptographic modules (FIPS 140-2 / 140-3 Level 3
or higher physical security) that never export private keys. A software
library storing keys in files, including this one, cannot meet that
requirement by itself. Use this library for signing where that rule does
not apply to you, and for verification, which SP 800-208 (Section 8.2)
does not restrict to hardware modules.

References: NIST SP 800-208, *Recommendation for Stateful Hash-Based
Signature Schemes*, October 2020, <https://doi.org/10.6028/NIST.SP.800-208>;
RFC 8554 (LMS); RFC 8391 (XMSS).

## The low-level API

```c
pqc_status_t pqc_sig_sign_stateful(const PQC_SIG *sig,
                                   uint8_t *signature, size_t *signature_len,
                                   const uint8_t *message, size_t message_len,
                                   uint8_t *secret_key);
```

`pqc_sig_sign_stateful()` signs with the index in `secret_key` and advances
that index in place. It still works as before, and the reserve-then-sign API
is built on it. With it, **you** must write the advanced key to durable
storage, and know that the write completed, before you release the
signature. Each of the failures under "How index reuse happens" is then up
to you to prevent. Use it only if you already have state management of
your own, for example an HSM-backed counter.

To move to the context API: store the secret key as you do today, create a
context from the stored bytes, and replace the sign-then-save sequence with
`pqc_sig_stateful_sign()` and a persist callback that does the save. The
stored key format is unchanged, so existing keys load as they are.

`pqc_sig_signatures_remaining()` works with either API.

## Stored key format

The persist callback receives exactly the bytes that `pqc_sig_keygen()`
writes (`pqc_sig_secret_key_size()` bytes), with the index field updated:
for LMS the big-endian `q` at offset 48, for XMSS the big-endian index at
offset 0. A key that has been fully reserved holds the number of OTS keys
(1024 for H10) as its index. That is a valid, exhausted key, not an error.
The layouts are internal and may change in a minor release; store and load
the bytes as an opaque blob.

## Testing

`tests/unit/test_sig_stateful.c` (CTest: `test_sig_stateful`) checks, for
LMS-SHA256-H10 and XMSS-SHA2-10-256:

- the callback stores a key before any signature from the range it reserves
  is released, and no released index ever reaches the stored one;
- a failing callback, including one that writes and then reports failure,
  produces no signature, consumes no index and leaves the reservation as it
  was, and a retry signs with the index that was next;
- contexts loaded again from the stored key never reuse an index or overlap
  an earlier reservation;
- exhaustion: reserving more than remain, clamping the last reservation,
  signing the last index, and the errors after that, also from the
  low-level API;
- argument and key validation.

The larger trees are not tested here because each signature currently
rebuilds the whole tree, which takes too long. The state handling does not
depend on the tree height.
