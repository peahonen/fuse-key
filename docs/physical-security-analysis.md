# Confidentiality after physical capture of an embedded device

## Scope and conclusion

This assessment covers the v2 scheme and implementation at commit
`65722ee49aeb93709a4221c7422505773bfcc545`. It is a source/design review, not a
penetration test or certification of any particular board, firmware image,
OpenSSL build, or storage device.

The adversary has complete physical custody of the embedded device, can copy
its storage, modify its software, and perform competent hardware and software
reverse engineering. Ordinary debugging equipment, storage readers, and
board-level experiments are within scope; unlimited budgets, semiconductor
fabrication facilities, and practical breaks of sound cryptographic primitives
are not assumed. Physical custody does not automatically imply every protected
chip can be read; debug locks, memory technology, and hardware protections must
be assessed on the actual device.

The asset is the confidentiality of plaintext written **before capture**.
Encrypted files have already been uploaded to a location beyond the adversary's
reach, but local encrypted copies remain. Loss, corruption, or deletion of those
local copies is not a primary concern. The inaccessible upload does not remove
the local attack surface: local ciphertext plus a recovered key is sufficient.
Pre-capture compromise is considered separately rather than silently assumed.

**The strongest deployment keeps only recipient public keys on the device,
closes completed files promptly, and prevents plaintext and FEKs from persisting
elsewhere.** Under sound randomness and cryptographic implementations, possession
of ciphertext and public keys alone does not provide an expected practical
recovery path for this adversary. This is a conditional design judgment, not a
claim that the repository establishes all these conditions.

**The scheme does not provide general protection against capture of a running
device that still holds relevant secrets.** A recovered FEK decrypts its entire
file, including older blocks. Any usable recipient private key can unwrap the
FEKs of all local files addressed to that key. Increasing RSA or AES key sizes
does not address extraction of those keys or copies of the plaintext.

## Capture-state distinctions

| State when the adversary gains access | Consequence for earlier plaintext |
| --- | --- |
| Powered off, only public keys provisioned, completed files closed, no recoverable RAM or persistent secret/plaintext copies | Strongest case: storage extraction yields ciphertext and visible metadata, not a decryption capability. |
| Running or suspended, public keys only, some files still open | Each retained FEK and any application buffers are at risk. Closed files with independently erased keys are not automatically exposed by one live FEK. |
| Recently powered off or reset | Memory remanence and boot-time memory handling are board-dependent; do not equate power loss with proven erasure. |
| Private key stored in readable flash, firmware, configuration, or a backup | The matching local archive is decryptable even after clean shutdown. |
| Private key loaded in software, or a hardware/remote provider usable by the captured device | Capturing bytes is not necessary if the adversary can invoke unwrap/decryption through the device's existing authority. |
| Plaintext, FEKs, or private keys recorded in swap, hibernation, crash dumps, temporary files, or earlier storage allocations | Closing files and wiping current process memory does not remove those persistent copies. |

The first row requires evidence for every condition. No specific capture state,
RAM technology, secure element, secure boot configuration, or absence of swap is
established by this repository.

## What the implementation provides

These are observations from the reviewed source, not inferred device settings:

- [src/crypto.c](../src/crypto.c), `fk_fek_generate` and `fk_fek_wrap`, generate
  a random 32-byte FEK and wrap that same FEK for each recipient with
  RSA-OAEP/SHA-256. One FEK lasts for the file's lifetime. Public keys and their
  identifiers are not secrets; recipient entries contain identifiers and
  wrapped FEKs, not the public or private keys themselves.
- [src/keys.c](../src/keys.c), `fk_key_load`, loads keys through OpenSSL
  OSSL_STORE/EVP. The interface permits providers but does not establish hardware
  isolation, authorization policies, or resistance to physical extraction.
- [src/config.c](../src/config.c) permits public-key-only write mode and also
  permits an optional private key. [src/filesystem.c](../src/filesystem.c)
  retains the configured private-key object until filesystem destruction.
  Therefore “write mode” alone does not prove the device lacks decryption keys.
- [src/snapshot.h](../src/snapshot.h) stores each live FEK in an ordinary node
  buffer. `impl_release`/`node_free` in `src/filesystem.c` cleanse the node when
  the last dependent handle is released. `fsync`, upload completion, rename,
  and unlink do not themselves destroy a live FEK. Read access through a live
  write-mode handle is an intentional feature.
- [src/snapshot.c](../src/snapshot.c) updates records in place by default.
  Optional power-loss protection journals old encrypted ranges before writing
  replacements and recovers them on mount. Changed records use fresh random
  nonces. [src/crypto.c](../src/crypto.c) uses AES-256-GCM with
  96-bit nonces and 128-bit tags; header/trailer HMACs protect metadata. Temporary
  plaintext/key buffers owned by these routines are cleansed on their normal
  cleanup paths. The caller, FUSE, kernel, and provider own additional buffers.
- The reviewed application sources contain no `mlock`/`mlockall`, dump-exclusion
  policy, secure-heap initialization, device tamper response, or hardware key
  isolation. These may be supplied externally, but cannot be credited without
  inspecting deployment configuration. `direct_io` in
  [src/fuse_main.c](../src/fuse_main.c) is not a guarantee that plaintext never
  exists elsewhere in system memory.
- [src/decrypt.c](../src/decrypt.c) deliberately writes plaintext files and
  `.fk-decrypt-*` temporary files. Ordinary failures attempt cleanup; crashes
  can leave temporary plaintext. Its safe publication logic prevents certain
  data-loss cases, not forensic recovery of previously written plaintext.

## Ranked confidentiality risks

Priority reflects relevance to this asset, not a measured exploit probability.
“Conditional” means the required device behavior is unknown; it does not mean
low impact. The findings below do not assert a demonstrated exploit.

| Priority | Recovery path | Prerequisite and impact | Status |
| --- | --- | --- | --- |
| Critical if present | Recover or invoke a recipient private key | A readable key, accessible provider, or sufficient service credentials can decrypt every matching retained file. | Private-key provisioning is supported; actual provisioning is unknown. |
| High | Extract a live FEK or plaintext | Running/suspended device, readable memory, or privileged execution exposes relevant files/buffers. | FEKs and plaintext exist in ordinary process memory during use. |
| High | Recover persisted secrets/plaintext | Swap, dumps, application spill files, maintenance decryption, or storage remnants bypass ciphertext protection. | Repository does not enforce a device-wide prevention policy. |
| High, conditional | Weak or repeated randomness | Predictable FEKs or repeated GCM key/nonce pairs can expose earlier data. | OpenSSL RNG calls are checked; platform entropy quality is unknown. |
| Workload-dependent | Excessive encryption under a single FEK | Random-nonce collision risk grows with every block encryption and overwrite. | No cumulative per-FEK invocation limit or rotation policy is implemented. |
| Hardware-dependent | Debug, bus, side-channel, or fault access | Can expose existing secrets or a usable unwrap capability; feasibility depends on the SoC and board. | No hardware assurance is established. |
| Conditional | Firmware, dependency, parser, or provider compromise | Compromised execution can disclose keys/plaintext still present or obtainable. | C/OpenSSL/FUSE/OS are part of the trusted computing base; no exhaustive security audit is claimed. |
| Certain leakage | Inspect filenames and header metadata | Reveals names, hierarchy, lengths, timestamps, modes, identifiers, and update information. | Intentionally visible in v2. |

### 1. Private-key placement dominates archive exposure

Audit production images, recovery partitions, provisioning backups, credentials,
service accounts, and debug tooling for **every** recipient. Multiple recipients
are alternative decryptors, not a threshold scheme: compromising any one
matching private key is sufficient. Using the same recipient across a fleet
also increases the impact of that key's compromise.

A private key encrypted at rest offers little protection if the device also
contains the password or can unlock it unattended. A non-exportable key can
still be an effective decryption oracle if captured firmware may ask a secure
element to unwrap arbitrary local FEKs. Here the returned FEK is used in host
memory by software AES-GCM; a provider-backed RSA key alone does not keep FEKs
or file plaintext off the host.

For this use case, retain all recipient private keys off the recording device
and deny it a service that will decrypt its old files after capture. Upload-only
credentials should not imply key-unwrapping authority. This does not assume the
adversary can access the already uploaded copies: an unwrap service could act
on the local copies instead.

There is no forward secrecy against later compromise of a recipient private
key: the persistent wrapped FEK remains sufficient to recover old content.
Replacing public-key configuration later does not revoke old wrapped copies.
Likewise, forgetting a local FEK is local exposure reduction, not global
cryptographic erasure while recipient private keys and wrapped FEKs still exist.

### 2. Live memory and key lifetime

Physical access may enable privileged software, debug-port reads, DMA, or memory
acquisition, depending on hardware protections. An attacker who can read the
relevant process memory need not distinguish an “upload completed” file from a
new one: a still-open file retains its FEK for both. Long-lived recording files
therefore create long historical exposure windows. A recovered FEK can also
decrypt older retained versions of that file's records if available.

The implemented `OPENSSL_cleanse` calls are useful, but apply to specific memory
ranges at specific cleanup points. They do not prove removal of prior copies
in caller buffers, registers, kernel/FUSE buffers, allocator snapshots, provider
contexts, or storage. A crash or forced reset may skip cleanup entirely.
Even normal close only establishes that the node's explicit cleanse ran, not
that every copy on the device is gone.

Memory remanence is a demonstrated attack class, but published DRAM results do
not prove that this embedded board is vulnerable, nor give a reliable waiting
period for its SRAM/DRAM. Validate the actual memory and reset path. See the
[Princeton cold-boot research report](https://blog.citp.princeton.edu/2008/02/21/new-research-result-cold-boot-attacks-disk-encryption/).

Mitigation: use short independently keyed files, release every dependent handle
promptly, and verify producer buffers are retired. Harden process inspection,
debug interfaces, and DMA access where supported. Lock and exclude sensitive
memory from dumps, checking failures and resource limits. These controls reduce
software exposure; they cannot promise confidentiality once an adversary can
read the physical memory containing the secret.

### 3. Plaintext outside the encrypted backing file

Trace the complete producer-to-upload path. Acquisition software can leave
plaintext in temporary recordings, logs, thumbnails, databases, error reports,
application caches, or deleted files even when the final write goes through
FUSE. Look at other partitions and peripherals as well as the `.enc` directory.
The kernel and applications must handle plaintext while the system runs.

Ordinary heap/stack pages may be swapped, and hibernation or crash collection can
persist RAM. Wiping RAM later cannot erase the earlier copy. Linux memory locks
address paging, not hibernation; `MADV_DONTDUMP` excludes selected pages from
process core dumps, not arbitrary kernel or firmware dumps. These controls are
not configured in this program. See [mlock(2)](https://man7.org/linux/man-pages/man2/mlock.2.html)
and [madvise(2)](https://man7.org/linux/man-pages/man2/madvise.2.html).

Avoid running `fuse-key-decrypt` on a device expected to survive capture: it
creates intentional plaintext on storage, including temporary output before
final publication. Removing the utility binary is not a security boundary if
a decryption key remains accessible; it only reduces accidental use.

A logical overwrite, truncate, or unlink is not a claim of physical erasure on
flash. Wear leveling and spare areas can retain prior contents outside normal
addressing. Conversely, extracting old **ciphertext only** is not a plaintext
recovery by itself: it becomes useful with an old key, weak randomness, nonce
reuse, or a plaintext copy. Choose sanitization by actual media capability,
rather than trusting file deletion. [NIST SP 800-88 Rev. 2, §3.1.1](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-88r2.pdf)
discusses these limits of overwriting flash.

For capture resistance, preventing persistent secret/plaintext copies from the
start is preferable to trying to sanitize the seized device. If swap or other
storage encryption is used, its unlocking key must also be unavailable to the
captor; unattended on-device unlocking can recreate the same problem.

### 4. Entropy and nonce lifetime

The code uses `RAND_priv_bytes` for FEKs and `RAND_bytes` for block nonces, and
checks failure returns. OpenSSL's default DRBG automatically seeds and reseeds
from operating-system sources. The platform must supply trustworthy entropy;
this source review does not demonstrate its quality on an early-boot embedded
image or under a custom provider. See [OpenSSL RAND documentation](https://docs.openssl.org/3.0/man7/RAND/).

Assess manufacturing clones, persisted seed handling, snapshot restoration,
boot entropy readiness, and vendor RNG integration. A deterministic or weak FEK
can be attacked offline using local authenticated ciphertext to check guesses.
Repeated FEKs across devices worsen separation. Simply learning a new FEK after
capture does not demonstrate recovery of past independent, securely generated
FEKs; that requires an additional weakness or retained state.

For independently uniform 96-bit nonces under one FEK, the birthday estimate is
`q*(q-1) / 2^97`, where `q` counts **all block encryptions under that FEK**, not
current blocks or current file size. Rewrites and encryptions in failed updates
count; discarding ciphertext does not undo prior nonce use. Derived examples:
`q = 2^24` gives about `2^-49`, and `q = 2^32` about `2^-33`.

NIST SP 800-38D §8.3 limits random-IV GCM to `2^32` encryption invocations per
key. v2 does not enforce a cumulative invocation budget: its size cap and
64-bit sequence cap are not that budget. Repeated key/nonce pairs reuse the
counter-mode keystream, exposing relationships between plaintexts and sometimes
allowing recovery using known plaintext; authentication can also fail. Different
AAD, block indices, or generations do not repair nonce reuse. See
[NIST SP 800-38D, §8.3 and Appendix A](https://nvlpubs.nist.gov/nistpubs/Legacy/SP/nistspecialpublication800-38d.pdf).

Recommendation: derive a conservative workload/key-lifetime limit and enforce
it or rotate into a new independently keyed file. Any future deterministic nonce
scheme needs crash-safe uniqueness across reopen, interrupted writes, rollback,
and restored state; the current header sequence alone is insufficient. Do not
replace random nonces with a naive sequence counter as a documentation fix.

### 5. Hardware and execution trust

Review UART consoles, JTAG/SWD, recovery boot modes, bootloader unlock paths,
external flash, accessible buses, and secrets in manufacturing interfaces.
Reading external flash may be straightforward; bypassing a correctly provisioned
secure element is a different, device-specific claim. Power/EM analysis or
fault injection may fit a skilled non-state adversary's resources on some
boards, but success is not established here. They matter when the device still
processes a relevant FEK, private key, or privileged unlock operation.

Secure boot, authenticated updates, rollback controls, restricted recovery,
and debug lockdown can make post-capture code execution harder. They do not
erase plaintext already stored or make exposed RAM secret. Device-bound storage
encryption can help against storage-only removal while still allowing an intact
captured device to decrypt if boot/unlock policy permits it.

Distinguish timelines: firmware or public-key substitution **before** a file
is written can capture its plaintext or wrap its FEK for an adversary. That is
a separate pre-capture compromise scenario. Changing public keys **after**
capture cannot rewrap an earlier FEK the attacker does not possess. Fully
replacing the OS after a clean shutdown does not by itself decrypt properly
protected historical files on a public-key-only device.

### 6. Implementation and integrity limits

The design uses standard OpenSSL primitives and verifies GCM before returning
read results. Header parsing is bounded; the repository tests malformed headers,
tampering, short files, and failure cleanup. These are useful controls, not
proof against all C memory-safety bugs, provider flaws, or hardware leakage.
Maintain and audit the actual OpenSSL, kernel, FUSE, and firmware builds. Static
linking simplifies deployment but also requires rebuilding to deliver dependency
security fixes. No particular unpatched CVE or exploitable memory bug is claimed
by this review.

The FEK is reused as the AES key and header/trailer HMAC key. This review does
not identify a practical recovery attack from that fact alone. Separating
cryptographic roles with a standard KDF would simplify a future design's
analysis, but needs a versioned format change and review; it does not solve
physical extraction of the root FEK.

The header/trailer do not commit to the exact current ciphertext of every
block. An older authenticated record with the same UUID, index, and plaintext
length can remain valid when its generation is no greater than the current
header sequence. Whole-file rollback is also not detected. These freshness
limitations, default-mode interrupted writes, and storage or filesystem
failures outside the optional journal's fsync guarantees primarily affect
integrity or availability.
They do not directly reveal past plaintext without a key or
an additional observable decryption path. Because the user's archive is already
safe elsewhere, they rank below key and plaintext exposure here. Do not treat
a successful integrity check as evidence of the newest data or proof of origin:
a holder of recipient public keys can create an entirely new valid encrypted
file of their own, which is not a way to decrypt an existing file.

### 7. Metadata and inference

Names and directory structure, exact plaintext sizes, stored mode/mtime, UUIDs,
recipient identifiers, header sequence, and record generations are visible.
Public-key fingerprints permit correlation when the corresponding public keys
are known. File lengths or descriptive filenames may themselves reveal sensitive
facts or strongly suggest content in a predictable application. Encrypting
file bytes does not hide those inferences.

If that leakage is part of the protected asset, use opaque names and an
additional protected metadata/container design. Padding and metadata encryption
would change the current compact-layout tradeoffs. The absence of public keys
inside `.enc` files adds no meaningful secrecy: public keys are meant to be
public, and the necessary secrets are FEKs and recipient private keys.

## Recommended deployment and validation priorities

These are proposed deployment requirements and follow-up work, not protections
already implemented or verified by this repository.

1. **Provision encryption only.** Verify production and recovery images contain
   only approved public keys and cannot obtain a private-key operation using
   captured credentials. Enumerate all recipients, not just the primary one.
2. **Bound the historical exposure window.** Use separate short files and confirm
   actual last-handle release and FEK cleanup after each file is finalized.
   Upload success or `fsync` alone is insufficient evidence. Bound encryptions
   per FEK as well as file duration/size.
3. **Prevent persistent plaintext and key copies.** Audit swap, hibernation,
   process/kernel/firmware dumps, logs, caches, maintenance commands, and
   application temporary files across the whole device. Validate any encrypted
   spill storage's key policy against intact-device capture.
4. **Harden the live system.** Add checked memory locking/dump exclusions where
   appropriate, and verify secure boot, debug restrictions, DMA isolation,
   recovery authorization, and updates on the real hardware. Document remaining
   limits for powered-on capture rather than assuming these measures solve it.
5. **Exercise capture scenarios with synthetic secrets.** Collect permitted
   process/RAM/storage images while recording, after upload but before release,
   after release, during suspend, after a crash, and after shutdown. Search for
   known plaintext, test FEKs, private-key material, and usable credentials;
   attempt to decrypt the corresponding local ciphertext with anything found.
   Absence in one image is evidence only for that scenario, not proof of erasure.
6. **Validate the deployed randomness and media.** Inspect entropy initialization
   and clone/restore behavior, establish nonce-volume budgets, and test the
   actual storage lifecycle with non-sensitive fixtures. Merely observing
   different random outputs does not establish entropy quality.

## Residual assessment

For a correctly provisioned public-key-only recorder with independently random
FEKs, bounded use, completed key cleanup, and no recoverable plaintext/key
copies, retaining `.enc` files on a captured device is consistent with protecting
historical content. The main practical recovery paths require an additional
secret, plaintext remnant, implementation failure, or revealing metadata.

The repository alone cannot establish that deployment profile. Its present
memory handling and optional private-key access make live capture and persistent
spill the first areas to validate. If confidentiality must hold even for the
currently open file on an arbitrarily captured running device, this software-only
scheme does not establish that requirement; the hardware boundary and data
acquisition architecture need a separate design and assessment.
