# fuse-key

A C11/libfuse3 filesystem that transparently encrypts regular file contents with
OpenSSL AES-256-GCM and wraps each file’s key for multiple RSA recipients.
`/mount/foo/bar.mp4` maps to `/backing/foo/bar.mp4.enc`. It supports random reads
and writes, directories, mode, mtime, rename, unlink, and truncate. The standalone
`fuse-key-decrypt` command restores encrypted files without mounting or linking
libfuse. See [docs/file-format.md](docs/file-format.md) for the v2 disk format.

See [the physical-capture threat analysis](docs/physical-security-analysis.md)
for confidentiality risks when an embedded device is seized, including key
lifetime, plaintext remnants, and hardware-dependent assumptions.

## Set up the build system (Debian/Ubuntu)

Install the compiler, GNU Make, CMake, pkg-config, and libfuse3 development and runtime packages, and OpenSSL development files using an account with sudo access:

```sh
sudo apt-get update
sudo apt-get install --no-install-recommends build-essential cmake pkg-config libfuse3-dev fuse3 libssl-dev openssl
```

Confirm the installed tools before configuring the project:

```sh
cc --version
cmake --version
make --version
pkg-config --modversion fuse3 openssl
openssl version
```

CMake must be version 3.20 or newer, and `make --version` should identify GNU
Make. Encryption requires OpenSSL 3.0 or newer, including its development
headers and libraries (`libssl-dev`); the `openssl` command alone is insufficient.

Core-only development requires `build-essential`, `cmake`, and `libssl-dev`;
use the
`FUSE_KEY_BUILD_FUSE=OFF` configuration below. Building the full executable
requires FUSE development files but does not require a mounted filesystem.

To run a mount, the host must provide a FUSE-capable kernel and an accessible
`/dev/fuse`. Check with `ls -l /dev/fuse`. If the device is absent on a Linux
host, an administrator can try `sudo modprobe fuse`. In a container or restricted
build environment, the administrator must expose the device and permit FUSE
mounts through the host/container configuration. Installing packages alone
does not grant those capabilities. Core tests can still run without them.

Package installation requires access to the configured package repositories
and permission to update system directories. If DNS fails or sudo is restricted,
provision the packages on the host or in the build image, then rerun the build
commands below.

## Build and test

Use a C11 compiler, CMake 3.20 or later, and GNU Make. To build the mountable
executable, also install pkg-config and libfuse3 development headers/libraries
(on Debian/Ubuntu: `build-essential cmake pkg-config libfuse3-dev libssl-dev openssl`).

```sh
cmake -S . -B build -G "Unix Makefiles"
make -C build
ctest --test-dir build --output-on-failure
```

The core, standalone decrypt command, and unit tests need neither FUSE
headers/libraries nor a mount:

```sh
cmake -S . -B build-core -G "Unix Makefiles" -DFUSE_KEY_BUILD_FUSE=OFF
make -C build-core
ctest --test-dir build-core --output-on-failure
```

FUSE support defaults to enabled; configuration fails clearly if its dependencies
are absent. Disable it explicitly for core-only development. Tests use a small
C test harness whose checks remain active in release builds.

## Decrypt without mounting

The build produces `fuse-key-decrypt` by default. It takes a matching private
key through an OpenSSL OSSL_STORE URI (a PEM path works) and one or more `.enc`
files. It strips the final `.enc` suffix, writes the plaintext beside the input,
then removes the encrypted input after successful conversion, like `gunzip`:

```sh
./build-core/fuse-key-decrypt --private-key /path/to/private.pem /backing/foo/bar.mp4.enc
# Produces /backing/foo/bar.mp4 and removes /backing/foo/bar.mp4.enc.
```

Use `--` before filenames that begin with `-`. Existing outputs, including
symlinks, are never replaced. Input must be a regular, singly linked v2 `.enc`
file; input symlinks are rejected. The command restores the authenticated mode
and mtime, but creates the file under the current user's ownership. Either
recipient's matching private key works. `--help` prints usage. Exit codes are
0 for complete success, 1 for key/conversion errors, and 2 for invalid arguments.
With multiple files, conversion continues after a file error and returns 1 if
any file failed.

Run while the backing files are unmounted and exclusively accessible to this
command. The tool authenticates the header, trailer, and every block, streaming
plaintext into a temporary file created with mode 0600 in the same directory.
It restores metadata and syncs the complete output before publishing it without
replacement, then syncs the directory before unlinking the encrypted source.
Authentication, key, and output-write failures retain the source and remove
partial temporary output. A failure after publication can leave both complete
files; a sync failure after source removal is reported with the complete output
still present. A crash or termination can leave `.fk-decrypt-*` temporary
plaintext files; review and remove these only while unmounted. No FUSE device,
FUSE library, mount privileges, or public key is needed for decryption.

For a FUSE-free build, install a C11 compiler, GNU Make, CMake 3.20+, and OpenSSL
3 development files (`build-essential cmake libssl-dev` on Debian/Ubuntu):

```sh
cmake -S . -B build-decrypt -G "Unix Makefiles" \
  -DFUSE_KEY_BUILD_FUSE=OFF -DBUILD_TESTING=OFF
make -C build-decrypt fuse-key-decrypt
```

This target links only the encryption/format library and OpenSSL, not the
filesystem core or libfuse. The code uses POSIX file APIs; Linux is verified.
Native Windows builds are not supported. To omit the command from other builds,
set `-DFUSE_KEY_BUILD_DECRYPT=OFF`.

### Optional static executable

Linux GNU/Clang toolchains can build a fully linked static executable when the
static OpenSSL and C runtime libraries are available:

```sh
cmake -S . -B build-decrypt-static -G "Unix Makefiles" \
  -DFUSE_KEY_BUILD_FUSE=OFF -DFUSE_KEY_DECRYPT_STATIC=ON \
  -DCMAKE_BUILD_TYPE=Release
make -C build-decrypt-static fuse-key-decrypt decrypt_tests decrypt_fault_tests
ctest --test-dir build-decrypt-static -R '^decrypt' --output-on-failure
readelf -l build-decrypt-static/fuse-key-decrypt
readelf -d build-decrypt-static/fuse-key-decrypt
```

A fully static ELF has no `INTERP` segment or `NEEDED` dynamic-library entries.
The option selects static OpenSSL and passes `-static`; it fails rather than
silently falling back when static libraries are missing. The static CLI is
verified with PEM RSA keys and OpenSSL's built-in default provider. glibc may
emit linker warnings about OpenSSL's optional `dlopen`/name-resolution paths.
External provider modules, non-file key URIs, or a different runtime environment
can still need runtime resources; static linking does not embed those modules
or OpenSSL configuration. Fully static builds on other platforms are unsupported.

## Run: write a new file, then read it back

Build the executable first. These examples use two terminals on a Linux host
with access to `/dev/fuse`. Run the mount commands from the repository root.
Use fresh example directories so the new key pair matches the file you create.

Prepare a disposable RSA key pair and empty backing/mount directories in
terminal 1. Keep the private key outside the repository:

```sh
mkdir -m 700 -p /tmp/fuse-key-example
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out /tmp/fuse-key-example/private.pem
chmod 600 /tmp/fuse-key-example/private.pem
openssl pkey -in /tmp/fuse-key-example/private.pem -pubout -out /tmp/fuse-key-example/public.pem
mkdir -p /tmp/fuse-key-mount /tmp/fuse-key-backing
```

### 1. Write mode: create, write, and close

In terminal 1, mount in write mode with the public key. The foreground command
stays running until terminal 2 unmounts the filesystem:

```sh
./build/fuse-key --backing /tmp/fuse-key-backing --mode write --public-key /tmp/fuse-key-example/public.pem -f /tmp/fuse-key-mount
```

Add `--power-loss-protection` to enable per-file undo journaling. It is off by
default; without it, v2 updates keep the faster direct in-place write path.

In terminal 2, create a directory and write a new file. The shell opens the
redirected file and closes it when `printf` finishes:

```sh
mkdir /tmp/fuse-key-mount/example
printf 'hello\n' > /tmp/fuse-key-mount/example/message.txt
ls -l /tmp/fuse-key-backing/example/message.txt.enc
fusermount3 -u /tmp/fuse-key-mount
```

Its encrypted contents remain in
`/tmp/fuse-key-backing/example/message.txt.enc`. This scenario needs only the
public key: after closing the last handle, reopening the file requires a
matching private key. Unmounting returns terminal 1 to its shell prompt.

#### Write call flow and backing storage

The FUSE callbacks in [src/fuse_main.c](src/fuse_main.c) delegate to the core in
[src/filesystem.c](src/filesystem.c). For this new-file example:

1. `mkdir` calls `directory_mkdir` → `fk_fs_mkdir`, creating the real backing
   directory `example` without a suffix. The shell’s file creation calls
   `file_create` → `fk_fs_create` → `impl_create`. `fk_backing_parent` in
   [src/backing.c](src/backing.c) walks directories using descriptors without
   following symlinks and maps `/example/message.txt` to `example/message.txt.enc`.
2. `impl_create` generates the file encryption key (FEK), wraps it with the
   configured RSA public key, and signs/serializes the header. By default it
   creates the final backing file directly and syncs it. With protection enabled,
   it writes and syncs a temporary empty encrypted file, renames it into place,
   and syncs the parent directory. The handle retains the FEK and descriptor.
3. `printf` writes through `file_write` → `fk_fs_write` → `impl_write` →
   `fk_snapshot_update` in [src/snapshot.c](src/snapshot.c). The default update
   writes one 50-byte AES-256-GCM record, the header with length 6 and sequence 2,
   and the authenticated trailer in place, then syncs the file. In protected
   mode this short append stays buffered until close; close commits it through
   the undo journal, syncs the updated file, records a durable commit marker,
   finalizes the length, and removes the journal. It uses the same FEK and a
   fresh nonce.
4. On close, FUSE’s `file_flush` → `fk_fs_sync` syncs the backing descriptor;
   `file_release` → `fk_fs_release` → `impl_release` drops the handle. When the
   last dependent handle closes, `node_free` closes the backing descriptor and
   cleanses the in-memory FEK. The wrapped key stays in the on-disk headers.

The backing file contains only the current state, with no padded final block:

```text
message.txt.enc (494 bytes with one RSA-2048 recipient):
  [404-byte header: size=6, sequence=2, wrapped FEK]
  [50-byte encrypted block 0][40-byte commit trailer]
```

Each header also contains the UUID, mode, mtime, recipients, and header MAC.
Each block record contains its index, generation, nonce, ciphertext, and tag.
See [docs/file-format.md](docs/file-format.md) for the exact byte layout.

### 2. Read mode: find, open, read, and close

In terminal 1, mount the same backing directory using the matching private key:

```sh
./build/fuse-key --backing /tmp/fuse-key-backing --mode read --private-key /tmp/fuse-key-example/private.pem -f /tmp/fuse-key-mount
```

In terminal 2, find `message.txt` in the listing and read it with `cat`, which
opens and closes the file automatically. Then unmount:

```sh
ls -l /tmp/fuse-key-mount/example
cat /tmp/fuse-key-mount/example/message.txt
fusermount3 -u /tmp/fuse-key-mount
```

The listing shows `message.txt` without the backing `.enc` suffix. `cat` prints
`hello` followed by a newline. Read mode permits listing and reading but rejects
filesystem mutations.

#### Read call flow and backing storage

1. `ls` uses `directory_opendir` → `fk_fs_opendir` to open the real backing
   directory, then `directory_readdir` → `fk_fs_list_handle` →
   `fk_backing_list_open` to enumerate it. Regular `.enc` names lose their suffix
   in the listing; other regular files are ignored. For `ls -l`, `file_getattr` →
   `fk_fs_stat` obtains the plaintext size, mode, and mtime from the file header.
2. `cat` opens the visible path through `file_open` → `fk_fs_open` → `impl_open`.
   `fk_backing_file` maps it to `example/message.txt.enc` and opens it read-only,
   rejecting symlinks and nonregular or hardlinked files. With no existing live
   node, `fk_snapshot_load_node` reads the single header and trailer with `pread`.
   It unwraps the FEK, verifies header and commit MACs, checks exact backing
   length, and records the header and first-block offset. Reopen does not modify
   the backing file or recover previous versions.
3. Reads call `file_read` → `fk_fs_read` → `impl_read` → `fk_snapshot_read_block`.
   Block `i` is read at `data_offset + i * FK_BLOCK_RECORD`; `fk_block_decrypt`
   authenticates its index, generation, nonce, ciphertext, and tag against the
   selected header context. The core stages the requested bytes before returning
   them, so failed authentication exposes no partial result. Here `cat` receives
   exactly 6 bytes; the final record contains no padding.
4. When `cat` closes the file, flush/release follow the same handle cleanup path
   as write mode. The last handle closes the backing descriptor and cleanses the
   FEK. The headers, encrypted blocks, and trailers remain available for later
   opens with a matching private key.

The core uses C11 plus POSIX descriptor APIs and pthreads; Linux is the verified
platform. The adapter uses kernel permission checks and direct I/O for coherent
shared handles. It explicitly limits idle FUSE workers to 10 to avoid libfuse
3.14's warning about its invalid unlimited default. Symlinks, hardlinks,
devices, xattrs, ownership changes, mmap,
and other operations outside the plan are unsupported.

## Use a smart card for the private key

This Debian/Ubuntu amd64 example uses an OpenSC-compatible smart card and the
OpenSSL 3 PKCS#11 provider. The card must support an RSA-2048 (or larger, up to
8192-bit) decryption key and RSA-OAEP with SHA-256 for both OAEP and MGF1.
Initialize the card and its user PIN according to its manufacturer's instructions;
the commands below generate a **new, non-extractable private key on the card**.
They do not import the PEM private key from the earlier example. Keep the card
inserted for read mode and standalone decryption. See the
[provider HOWTO](https://github.com/openssl-projects/pkcs11-provider/blob/main/HOWTO.md)
and [OpenSC key-generation guide](https://github.com/OpenSC/OpenSC/wiki/Using-pkcs11-tool-and-OpenSSL)
for other cards and operating systems.

Install the provider, OpenSC driver/tools, and smart-card service. These paths
are for amd64 Debian/Ubuntu; check `dpkg -L pkcs11-provider opensc-pkcs11` and
substitute the installed paths on other architectures:

```sh
sudo apt-get install pkcs11-provider opensc opensc-pkcs11 pcscd
mkdir -m 700 /tmp/fuse-key-card-example
mkdir -p /tmp/fuse-key-card-mount /tmp/fuse-key-card-backing
pkcs11-tool --module /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so \
  --login --keypairgen --key-type RSA:2048 --usage-decrypt --sensitive \
  --id 01 --label fuse-key
```

The tool prompts for the card PIN. If the card already contains a suitable RSA
decryption key, skip generation and use its ID in the URI below. Check the
available key IDs with `pkcs11-tool --login --list-objects --type privkey`
using the same `--module` path.
The example ID `01` is a hex byte in `pkcs11-tool` and `%01` in the PKCS#11 URI.

This program opens keys with OpenSSL `OSSL_STORE` but does not supply an
interactive PIN callback. Create a user-only PIN file and a local OpenSSL
configuration that loads both the default and PKCS#11 providers. Enter the PIN
at the prompt, never as a command-line argument. The PIN file is sensitive;
keep it outside the repository and remove it when finished.

```bash
umask 077
read -r -s -p 'Card user PIN: ' CARD_PIN; printf '\n'
printf '%s\n' "$CARD_PIN" > /tmp/fuse-key-card-example/card.pin
unset CARD_PIN
cat > /tmp/fuse-key-card-example/openssl.cnf <<'EOF'
openssl_conf = openssl_init

[openssl_init]
providers = providers

[providers]
default = default_provider
pkcs11 = pkcs11_provider

[default_provider]
activate = 1

[pkcs11_provider]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /usr/lib/x86_64-linux-gnu/opensc-pkcs11.so
pkcs11-module-token-pin = file:/tmp/fuse-key-card-example/card.pin
activate = 1
EOF
export OPENSSL_CONF=/tmp/fuse-key-card-example/openssl.cnf
openssl list -providers
openssl pkey -in 'pkcs11:id=%01;type=public' -pubin -pubout \
  -out /tmp/fuse-key-card-example/public.pem
```

The `openssl list` output should include `default` and `pkcs11`. The exported
PEM contains only the public key; the private key remains on the card. Some
cards expose the public key through a certificate instead: export the
certificate and use `openssl x509 -in card-cert.pem -pubkey -noout -out
/tmp/fuse-key-card-example/public.pem`. Before creating files, verify this
card/provider combination can perform the exact RSA-OAEP operation used for
file-key unwrapping:

```sh
openssl rand -out /tmp/fuse-key-card-example/probe.bin 32
openssl pkeyutl -encrypt -pubin -inkey /tmp/fuse-key-card-example/public.pem \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 \
  -pkeyopt rsa_mgf1_md:sha256 -in /tmp/fuse-key-card-example/probe.bin \
  -out /tmp/fuse-key-card-example/probe.enc
openssl pkeyutl -decrypt -inkey 'pkcs11:id=%01;type=private' \
  -pkeyopt rsa_padding_mode:oaep -pkeyopt rsa_oaep_md:sha256 \
  -pkeyopt rsa_mgf1_md:sha256 -in /tmp/fuse-key-card-example/probe.enc \
  -out /tmp/fuse-key-card-example/probe.dec
cmp /tmp/fuse-key-card-example/probe.bin /tmp/fuse-key-card-example/probe.dec
```

`cmp` should exit successfully without output. Use the public key to create an
encrypted file, then unmount before reading it with the card:

```sh
./build/fuse-key --backing /tmp/fuse-key-card-backing --mode write \
  --public-key /tmp/fuse-key-card-example/public.pem -f /tmp/fuse-key-card-mount
# In another terminal: printf 'hello\n' > /tmp/fuse-key-card-mount/message.txt
# Then: fusermount3 -u /tmp/fuse-key-card-mount
./build/fuse-key --backing /tmp/fuse-key-card-backing --mode read \
  --private-key 'pkcs11:id=%01;type=private' -f /tmp/fuse-key-card-mount
# In another terminal: cat /tmp/fuse-key-card-mount/message.txt
# Then: fusermount3 -u /tmp/fuse-key-card-mount
```

Run both mount commands with `OPENSSL_CONF` exported in their environment. The
same card URI also works with `fuse-key-decrypt --private-key` when the backing
directory is unmounted. Remove the PIN file after unmounting with
`rm /tmp/fuse-key-card-example/card.pin`; a later read
requires the card and PIN again. The card must permit OAEP-SHA256 decryption;
some cards support RSA keys but lack this mechanism.

## Development

`include/fuse_key/` declares the FUSE-independent core. `src/filesystem.c`
handles operations, `src/snapshot.c` persists compact encrypted files, `src/format.c`
serializes headers, and `src/keys.c` loads provider keys. `src/fuse_main.c`
adapts the core to libfuse3; `tests/` covers both layers. Use four-space indentation, `fk_` prefixes for public core functions,
and the compiler warnings configured in CMake. Tests cover metadata, invalid
paths and arguments, exact listings, pagination, and full output buffers.
The adapter follows the [libfuse3 high-level API](https://libfuse.github.io/doxygen/structfuse__operations.html).

## Encrypted file format (v2)

An `.enc` file contains a single header, ordered encrypted block records, and
a commit trailer. All offsets and lengths below are in bytes. Integers are
unsigned big endian, except mtime seconds, which use signed 64-bit
two's-complement Unix time. Fields are serialized individually, without C
structure padding. v1 and unknown versions are rejected; there is no automatic
migration. [docs/file-format.md](docs/file-format.md) is the normative specification.

Let `S` be the plaintext length, `H` the header length, and
`N = ceil(S / 65536)` the number of blocks. The physical layout is:

```text
offset 0                 header (H bytes)
offset H                 block records 0 through N - 1 (S + 44*N bytes)
offset H + S + 44*N       commit trailer (40 bytes)
```

The exact backing-file logical length (`st_size`) must be
`H + S + 44*N + 40`. There are no gaps, padded ciphertext, or previous snapshots.
For `S = 0`, `N = 0` and the trailer immediately follows the header.

### Header

| Offset | Length | Field and constraints |
| --- | --- | --- |
| 0 | 8 | Magic: ASCII `FKEYS002` |
| 8 | 4 | Version: 2 |
| 12 | 4 | `H`: total header length, including its MAC |
| 16 | 16 | Random file UUID |
| 32 | 8 | `S`: plaintext length, at most `2^40` bytes (1 TiB) |
| 40 | 4 | Permission bits; only octal `0777` bits may be set |
| 44 | 8 | Signed mtime seconds |
| 52 | 4 | Mtime nanoseconds, less than 1,000,000,000 |
| 56 | 4 | Recipient count `R`, from 1 through 16 |
| 60 | 8 | Nonzero header sequence; starts at 1 and increases for each persisted update |
| 68 | 8 | `N`: must equal `ceil(S / 65536)` |
| 76 | 4 | Reserved: zero |
| 80 | Variable | Exactly `R` recipient records, concatenated |
| `H - 32` | 32 | Header MAC: HMAC-SHA256 keyed by FEK over bytes `[0, H - 32)` |

The header is authenticated but not encrypted: metadata, recipient identifiers,
and wrapped keys are visible in backing storage.

### Recipient records and file key

Each recipient record has the following layout, with offsets relative to its
start and `W` denoting the wrapped-key length:

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 32 | Key identifier: SHA-256 of DER SubjectPublicKeyInfo |
| 32 | 4 | `W`: wrapped-key length, from 256 through 1024 |
| 36 | `W` | RSA-OAEP ciphertext wrapping the 32-byte FEK |

Identifiers must be unique within the header. Public and private keys themselves
are **not stored** in `.enc` files. Each recipient's public key encrypts the
same random 256-bit file encryption key (FEK), using RSA-OAEP with SHA-256 for
both OAEP and MGF1 and an empty label. Supported RSA keys are 2048–8192 bits.
A matching private key is required to unwrap the FEK after all live handles close.
The FEK remains fixed for the lifetime of the file.

Each recipient occupies `36 + W` bytes, so
`H = 80 + sum(36 + W) + 32`, from 404 through 17,072 bytes. One RSA-2048
recipient gives `H = 404`; two give `H = 696`.

### Encrypted block records

Block indices are zero based. Block `i` starts at `H + i*65580`, with plaintext
and ciphertext length `L = min(65536, S - i*65536)`. Only the final block can be
shorter than 65,536 bytes; it has no padding. Record offsets are relative to
the start of that block:

| Offset | Length | Field |
| --- | --- | --- |
| 0 | 8 | Block index: must equal `i` |
| 8 | 8 | Generation: at least 1 and at most the authenticated header sequence |
| 16 | 12 | Fresh random AES-GCM nonce |
| 28 | `L` | AES-256-GCM ciphertext, encrypted with the FEK |
| `28 + L` | 16 | GCM authentication tag |

Each record occupies `L + 44` bytes. GCM associated data is the following exact
48-byte concatenation, with all integer fields encoded as 8-byte big endian:

```text
ASCII "FKBLOCK2" || UUID || block index || generation || L
       8 bytes     16 bytes    8 bytes       8 bytes    8 bytes
```

Associated data is constructed from the record and header; it is not stored as
a separate field. Rewritten blocks use the new header sequence as their
generation and receive fresh nonces. Untouched blocks retain their bytes and
generation. Block authentication is independent of the changing header MAC,
so metadata updates need not re-encrypt file contents.

### Commit trailer and validation

The trailer contains ASCII `FKCOMMIT` (8 bytes), followed by a 32-byte
HMAC-SHA256 keyed by the FEK over `ASCII "commit" || complete header`.
The complete header includes its own MAC; the lowercase domain is six bytes
and has no terminating NUL. The trailer authenticates the current header;
individual GCM tags authenticate block contents.

Reopen checks the exact backing length and header/trailer structure, then
verifies their MACs when a matching key is available. Blocks authenticate when
read or consumed by an update. Failed reads expose no partial plaintext. The
optional power-loss protection setting uses a per-file undo journal and mount
recovery; it does not change the v2 data-file layout. Authentication does not
detect replay of older valid encrypted data.

For example, six plaintext bytes with one RSA-2048 recipient occupy
`404 + (6 + 44) + 40 = 494` backing bytes. The empty-file structural fixture
is [tests/fixtures/header-v2.hex](tests/fixtures/header-v2.hex); its synthetic
wrapped key and zero MAC demonstrate encoding, not valid authentication.

## Verification

CTest includes malformed-input stress (10,000 deterministic mutations), fault
injection, process termination during journaled writes, concurrent writes and
append handles, and FUSE callback tests. Persistence tests verify recovery of
old and committed contents across overwrite, shrink, extension, and creation.
They also verify that default mode keeps the backing inode stable and creates
no journal. Tests do not remove power from a device; protection assumes the
journaling filesystem and storage stack honor file and directory fsync ordering.
With Python 3, the full build also registers `mounted`, which generates temporary
keys and mounts write/read modes with two recipients and an unmatched key.
It verifies seek I/O, gaps, truncation, metadata, rename/replacement, open-file
removal, ignored files, permissions, and ciphertext corruption. Missing or
inaccessible `/dev/fuse` returns CTest skip code 77. Run on a FUSE-capable host:

```sh
ctest --test-dir build -R mounted --output-on-failure
```

AddressSanitizer, LeakSanitizer, and UndefinedBehaviorSanitizer verification:

```sh
cmake -S . -B build-sanitize -G "Unix Makefiles" -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-omit-frame-pointer" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"
make -C build-sanitize
ctest --test-dir build-sanitize --output-on-failure
```

LeakSanitizer needs an untraced process; run outside a tracing sandbox rather
than suppressing leak checks. The same host access may be needed for mounting.
A strict core-only release configuration also verifies C11 warnings and checks
that tests stay active under NDEBUG:

```sh
cmake -S . -B build-core-release -G "Unix Makefiles" \
  -DFUSE_KEY_BUILD_FUSE=OFF -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_FLAGS="-Werror -pedantic-errors"
make -C build-core-release
ctest --test-dir build-core-release --output-on-failure
```

Verified on Linux with GCC, OpenSSL 3, and libfuse3. The v2 full build registers
15 tests: all passed in both the normal and ASan/LSan/UBSan suites, including
mounted integration. All 13 strict core-only release tests passed. Sanitizer
checks ran outside the tracing sandbox, as required by LeakSanitizer. Mounted
tests skip when `/dev/fuse` is inaccessible. GCC’s static analyzer can also
check the core:

```sh
cmake -S . -B build-analyze -G "Unix Makefiles" \
  -DFUSE_KEY_BUILD_FUSE=OFF -DBUILD_TESTING=OFF \
  -DCMAKE_C_FLAGS="-fanalyzer -Werror"
make -C build-analyze
```

Other operating systems and 32-bit hosts are unverified;
Linux linker fault-injection tests are omitted on other toolchains.

## Known limitations

Power-loss protection is opt-in. It writes old affected encrypted ranges to a
hidden journal and rewrites those ranges in place, so write volume scales with
the number of affected blocks. Sequential appends are buffered to a 64 KiB
block boundary, then committed once; flush, fsync, close, or a non-append update
also commits a partial block. Reads and stat on open handles include buffered
bytes. Data still buffered when power fails is lost, so applications that need
acknowledged writes to survive power loss must call fsync. Journals left by a
crash are recovered at the next mount, including when protection is disabled
for that mount. Default mode does not journal updates and can leave a file
unreadable after an interrupted write.
Reads stage the requested range in memory before exposing authenticated bytes.
There is no secure deletion, replay detection, or external freshness state.
Metadata of files without an available FEK cannot be authenticated.

Libfuse temporarily retains unlinked open files as `.fuse_hidden` plus 16 hex
characters (encrypted in backing storage) to preserve descriptor operations.
Those reserved names are omitted from mounted directory listings; applications
should avoid them. A process crash can leave such entries for manual cleanup
while unmounted. Directory handles retain descriptors across renames. Directory
listing cookies are stable only while contents do not change. The backing root
must be exclusively managed by this filesystem, with one cooperating mount at
a time. Supported permission bits are 0777; special bits and ownership changes
are outside the v2 format. File atime updates are not persisted.
