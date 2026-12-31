# Changelog

All notable changes to docxplus. Format follows [Keep a Changelog](https://keepachangelog.com/);
versioning is [semantic](https://semver.org/).

Findings referenced by number are recorded in full in [`docs/redteam-audit.md`](docs/redteam-audit.md).

## [Unreleased]

### Added

- Standardized documentation, release metadata, CI and verification records.

### Fixed

- The manuscript renderer follows the authored section list and excludes
  template placeholders.
- The 2.3.0 release record agrees with the citation metadata and tagged changelog.

## [2.3.0] — 2026-11-10

### Added

- Cross-profile `audit` and `audit_files`/`audit_document`: independent structural,
  declaration, threat and complete-key trust reports, preserving failed and
  successful batch peers with explicit file/count admission bounds.
- Cross-profile `compare` and `compare_documents`: complete module-record,
  current logical package and signer-policy differences without decoding,
  decrypting or claiming rendered/plaintext equivalence. Invalid input produces
  indeterminate equality, never equality by normalization.
- Cross-profile `export` and `export_modules`: exact packed plaintext and a
  deterministic ordinal-file index, private modes and native atomic no-replace
  publication. Nested documents, projects, custom codecs and recipes stay inert.
- Shared non-decoding `inspect_document` and bounded, no-follow file admission.
- The isolated release guest exercises installed-console audit, comparison and
  complete bulk recovery for both profiles, retaining real reports and checking
  recovered bytes independently of the source-tree imports.

### Fixed

- Reject retained ODT intelligence authority naming a missing JSON part; direct
  readers also reject a present empty manifest instead of synthesizing one.
- Preserve the direct profile parsers' error contracts in generic dispatch;
  malformed DOCX relationship indexes still raise `OpcError`.
- Required-signature policies compare complete decoded key identities, not hex
  spelling, in both existing readers and the new inspection consumers.
- Route bulk threshold credentials by each module's existing complete share
  commitments without weakening checksum, distinct-share or AEAD checks.
- Close admitted file descriptors on every refusal, including nonregular files,
  preventing repeated failed intake from exhausting subsequent regular reads.
- Keep export index accounting linear in encoded index size instead of encoding
  the complete index after every module. Payload-plus-index limits remain exact.
- Derive isolated build epochs from the snapshot's UTC citation release date,
  rather than retaining an image's historical date in later manuscripts.

### Security

- Publish from a descriptor-pinned private holder and clean plaintext relative to
  that holder. Refuse peer-writable or other-owned destination parents; never
  recursively clean a holder by re-opening its externally visible name. Parent
  ACLs, same-UID processes and the filesystem remain trusted boundaries.

### Changed

- Label the README DOI as the historical 1.0.1 archive; current citation/version
  authority remains CITATION.cff. No new archival DOI is claimed.
- Narrow the manuscript's custom-XML claim to implemented registration and selected
  structural checks; no complete schema or universal consumer conformance is claimed.

### Documentation

- Use existing or privately built steganographer binaries without directing agents
  to modify sibling checkouts; align the Ruff guidance with the pinned venv gate.
- Describe the authoritative manifest without implying every document is signed;
  preserve the separate pinned-key authenticity contract.
- Clarify Workflowz TODO closure: implemented items, bounded reviews, fresh gate
  evidence, owner-decision backlog and publication admission are distinct.

## [2.2.2] — 2026-11-10

### Added

- Explicit native release-asset planning and publication adapter with expiring,
  byte-bound confirmation, qualified artifact/source/validation/checksum binding
  and refusal-only remote reconciliation. Matching assets are retained on explicit
  resumed runs; publication still requires authentic native admission and separate
  runtime qualification. Metadata has pre-parser bounds, checksums use LF/CRLF,
  binary readback has a supervised deadline, and ambiguous publication stays unknown.
- Real-file publication regressions for plan corruption/time bounds, unsafe local
  files, receipt/checksum drift, remote identity conflicts and idempotent retention.

### Fixed

- Release admission rejects conflicting package, lock, citation, CodeMeta, Zenodo
  and skill versions before creating provisioning output or contacting Docker.
  Version inspection parses literal metadata/source without importing the snapshot.
- CodeMeta and the repository skill follow the authoritative package version.
- Manuscript payload-flow figures keep channel headings and KDF details inside
  their boxes, distinguish hybrid recipients from classical-only examples, and
  keep the evidence note inside the rendered page margins.
- Manuscript figures and captions report the shipped ODT metadata transport,
  distinguish optional/new document parts from required parts, and label the
  metadata ceiling as implementation policy rather than an Office-format limit.
  The Python LSB capacity curve stops at the supported decoded-pixel budget.
- Source test-function inventory is not labelled mock-free or treated as passed
  cases. macOS execution prose states the actual fork-denial policy and limits.

### Security

- Remove the unused standalone `wheel==0.45.1` CLI from the release image
  ([GHSA-8rrh-rw8j-w5fx](https://osv.dev/vulnerability/GHSA-8rrh-rw8j-w5fx)).
  The pinned Setuptools backend provides wheel building without that dependency.
- Linux reproduction joins its pinned namespace init before killing/reaping the
  bubblewrap monitor. SIGKILL delivery alone could return from timeout cleanup
  while a descendant was still live; a bounded failed join now refuses collection.
  Real Linux regressions acknowledge a live project writer, assert immediate FIFO
  resource release and namespace liveness, and cover ordinary/setsid children,
  grandchildren, nonzero exits and threaded-init timeouts without timer-based proof.

### Changed

- Express the unchanged MIT license as SPDX metadata and require Setuptools 77+
  so builds do not rely on the deprecated TOML license-table representation.

## [2.2.1] — 2026-11-09

### Fixed

- Citation and Zenodo metadata now report 2.2.1, and the duplicate `2.0.0`
  changelog headings are merged without dropping content. The 2.2.0 code is
  unchanged; this patch restores release metadata coherence.

## [2.2.0] — 2026-11-09

### Added

- ODT CLI channel selection: `odt-build --module SLOT[:CHANNEL]:FILE` now accepts
  `odt_package_part` (the default), `odt_metadata` and `stego_media`. Only a known
  channel id in the middle field reinterprets the older `SLOT:FILE` form, so
  colon-bearing legacy paths keep working.

### Changed

- Reproduction output matching tokenises each pattern once per collection and each
  relative path once, instead of splitting both for every entry/pattern pair.

### Fixed

- The ODF metadata channel now authors into a valid metadata-free base by creating
  the optional `office:document-meta/office:meta` tree; malformed existing
  `meta.xml` is still refused.
- The manuscript PDF gate fails closed when `pandoc`, `pandoc-crossref` or the
  configured engine is missing. CI runs the explicitly named `--text-only` mode,
  and release validation compiles the PDF with the pinned toolchain.
- The Linux descendant-custody regression test compared `str` namespace identities
  with `pathlib.Path` objects, making its liveness observation vacuous; both sides
  are now strings.

## [2.1.0] — 2026-11-08

### Security

- The `media` extra now requires Pillow >= 13.0.0, and the locked development and
  CI environment moves from 12.3.0. Pillow 13.0.0 fixes the open decoder
  memory-safety advisories (including critical heap overflows reachable from a
  crafted image), which matters because the media channel opens carriers carried
  by untrusted documents. Installations pinned to an older Pillow must upgrade.

### Added

- ODF `metadata` channel (`odt_metadata`): base64 in a `meta:user-defined` field
  named `dxplus_<slot>` in `meta.xml`. It preserves pre-existing user-defined
  fields and refuses a name collision, shares the OOXML ceiling and sealing
  composition, and is wired through `OdtPlusBuilder`, `OdtPlusReader`, the
  manifest dispatcher, the validator and the profile-aware registry. Round-trip,
  capacity, collision, signature and tamper tests cover it.

### Changed

- Untrusted content-types intake keeps one casefolded Override index instead of
  rescanning every prior declaration, removing a quadratic admission path.
  Reproduction output transcripts resolve the project root once, and DXE2/DXE3
  envelope construction no longer copies the encrypted body through a temporary.
  Public intake and reader boundaries gained return/package annotations.
- The Linux descendant-custody regression now checks process liveness instead of
  racing a sleep, and secret publication has real filesystem failure-path tests
  (read-only staging directory, failed `os.replace` onto a directory).

## [2.0.0] — 2026-11-08

- Linux reproduction runs the command as private PID 1 and pins bubblewrap's
  reported init with a pidfd, so success, timeout and cleanup destroy the
  namespace and every detached descendant instead of leaving a helper-reaper
  zombie; missing pidfd support refuses. `--` terminates bubblewrap's own
  options, so a carried recipe cannot supply `--share-net`/`--bind`; a program
  name beginning with `-` refuses before any process starts.

- Release validation offers the validate-only
  `--allow-unmasked-procfs-for-daemon ID` exception for an explicitly selected,
  provision-bound Linux rootless daemon inside an operator-controlled isolated VM.
  Default proc/kernel masking incompatibility still refuses; no automatic fallback
  or host/global policy changes. The container-only `systempaths=unconfined`
  profile loses Docker's outer proc and kernel-path masking/read-only defenses
  while retaining production bubblewrap, private PID/proc and every other
  confinement/custody control. Actual qualification adds kernel read-only `/sys`
  and non-mutating kernel-control write-open attempts (EACCES/EPERM/EROFS, or
  ENOENT where the interface is absent) alongside namespace, ancestor PID/proc
  invisibility and signal, positive scratch and detached-child probes. Fresh
  source-bound receipts remain required; this is not a new qualification claim.

- Clean cutover to authenticated manifest **format 3.0**: profile-separated typed,
  counted, length-framed part/hash/type/authority/relationship transcripts include
  relationship IDs. Primary algorithms and co-signer identities/algorithms are
  authenticated. Rebuild and re-sign trusted format-2 inputs; no legacy verifier.
- Genuine provider ML-KEM-768/ML-DSA-65 (`cryptography >= 50`) reaches DOCX/ODT
  signing, co-signing and recipient sealing. Portable suite-typed DXHK private keys
  validate derived public halves; mixed/ambiguous families and simulated material
  refuse. Pin full composite keys; component standards do not certify the product.
- Threshold share tags are checksums, not VSS. Signed full-share commitments
  authenticate issued bytes only under a verified, pinned manifest.
- Password modules admit exactly two frames before KDF work, with common bounded
  KDF parameters and power-of-two padding. No universal deniability claim.
- Shared archive preflight caps ZIP-directory allocation and bounded gzip/TAR
  metadata. Package compression agrees with reader limits; intake includes UTF-16
  XML, channel/path budgets and unsupported-channel refusal. Generic dispatch
  normalizes ZIP/package-admission errors to `ContainerError`.
- Descriptor-pinned bounded project capture and fresh private extraction refuse
  unsafe paths, existing nonempty trees and missing platform capabilities.
  Secret/document/share/key outputs preflight and stage before per-entry atomic
  publication; the set is not cross-file crash-atomic.
- Typed JSON/text/project CLI sealing includes threshold and portable hybrid keys.
  Rust media capacity queries the actual CLI with the encoding metadata/signing
  policy. DXL1 rejects truncated/overlength frames; statistics expose `p_value`
  for pair-equality compatibility, not an embedding posterior.
- Media extraction requires an explicit supported backend and nonempty `parts`;
  obsolete single-part aliases and MCE part/namespace guessing are removed.
- Namespace-aware insertion preserves existing XML/QName bindings and terminal
  section properties in both profiles. DOCX drawing IDs include header/body IDs;
  custom-property allocation recognizes numeric PID aliases without rewriting them.
- Duplicate co-signing identities refuse before base-package mutation, rather than
  producing a document that its own reader cannot open.
- Reproduction authenticates `docxplus-output-tree-v3-blake2b-256`, refuses old or
  missing schemes before execution, and reports `source_match`. Private scratch,
  Linux PID/proc/session custody and reaping remain platform-qualified controls;
  macOS Seatbelt denies process creation, so subprocess recipes require Linux.
  Host-root readability remains.
- Evidence checks use actual exported artifacts, bidirectional project inventories
  and one reference dossier. The Office gate retains render-save-render PDF/text/
  raster receipts without claiming payload preservation through editing.
  Host qualification binds all sixteen Office artifacts to collected hashes/sizes,
  installed-wheel inputs, runtime tools, actual text and both no-skip JUnit suites.
  Wheel build/validate/extract exercises all four non-media DOCX channels and ODT
  package parts before actual Office render-save-render.
- Historical audit records and reports remain historical. Each release requires
  fresh source-bound qualification and regenerated manuscript/examples.

Release receipts identify the exercised source, tools, coverage, artifacts and
Office controls. No version-specific DOI is assigned without its own archival record.

## [1.1.0] — 2026-11-07

### Changed

- The optional steganographer bridge consumes the 0.8 CLI success envelope and
  returns its analysis `result`, preserving `analyze_carrier` and
  `steganalysis_report()["external_analysis"]` as analysis dictionaries with
  `detected` and `analysis_type`. Invalid response contracts and real CLI failures
  raise `StegError`; legacy unwrapped output is not supported. Generic-packet
  encode/decode and the DOCX/ODT media layouts are unchanged.
- Default sibling-checkout discovery uses `project_paths.project_root()` instead
  of a stale package-parent depth. Fresh pipeline setup installs all locked
  development, media and figure extras rather than silently omitting rendering.
- Citation metadata no longer assigns [1.0.1's archived DOI](https://zenodo.org/records/21985580)
  to 1.1.0. The project concept badge remains; a new version DOI requires its own
  archival record.
- Release validation separates source-bound image acquisition from offline,
  unprivileged Linux compute with real bubblewrap qualification, read-only
  source/runtime, no host mounts, hard lifetime bounds and verified evidence
  custody. The full pipeline retains its 90% coverage floor and real renderer.
- Regression coverage checks decoded cover opacity/contrast and consumer-visible
  signer, tamper, privacy-padding, extraction-preservation and append-only proof
  boundaries instead of file-size growth or mocked forwarding.

### Added

- **The `stego_media` channel crosses to ODF.** `OdtStegMediaChannel` (in
  `src/docxplus/channels/stego_media.py`) carries a payload in the LSBs of a PNG at
  `Pictures/figureN.png` that the document visibly renders through a
  `<draw:frame>` in `content.xml`. It subclasses the OOXML channel so the decode
  path — backend dispatch, redundancy, digest-verified replica selection — is one
  implementation; only placement differs. `OdtPlusBuilder.add_module` gained
  `channel_id`/`**channel_kwargs`; the ODT reader and validator dispatch on the
  recorded channel instead of assuming a package-entry part. Sealed (password)
  modules compose with concealment; the ODT builder still refuses unknown channel
  ids at authoring time. Real round-trip tests live in `tests/test_odt_container.py`
  (`-k stego`); `docs/channels.md`, `docs/format-spec.md`, the parity figure, its
  caption, and `TODO.md` all updated (one unbuilt analogue remains: `metadata`).

### Fixed

- ODT recipient padding now reaches shared sealing rather than being swallowed as
  channel options, so fixed buckets conceal count and undersized buckets fail
  without replacing an existing document, as in DOCX.
- Project archives preserve the source executable metadata bit on `noexec`
  storage instead of mistaking mount policy for file permissions.
- The rendered ODF parity panel now includes both package-entry and `stego_media`
  transports. Artifact-level regressions check channel/crypto claims, mixed
  fidelity outcomes and readable security/reproduction boundaries.
- Authored manuscript figure links now resolve from `docs/manuscript/` and the
  generated manuscript tree. Missing-image diagnostics remain fatal; PDF
  compilation cannot silently substitute descriptions for the eight figures.

- **Four stale `manuscript/` paths survived the `docs/manuscript/` migration.**
  `tests/test_numbering.py`, `tests/test_manuscript_vars.py` (three call sites),
  and `scripts/render_manuscript.py` still read the retired root-level directory,
  so 4 tests failed on pristine HEAD and the renderer pointed at nothing. All now
  go through `docxplus.project_paths.source_manuscript_dir()`, the single resolver,
  so a future relocation is one edit. The parity-caption guard's regex also
  accepted only plural wording ("analogues that are"); it now accepts singular or
  plural so a one-item list cannot fail the prose.

- **CI's first lint gate was red on `ruff` 0.16.5.** `uvx ruff check src scripts
  tests` — the gate CI runs before the test suite — reported 53 findings on
  pristine HEAD (they had accumulated across ruff releases against an unpinned
  gate). All 53 fixed at the root: three shebang scripts made executable
  (EXE001); blind `pytest.raises(Exception)` assertions narrowed to the actual
  contract exceptions (`ContainerError`, `ValueError`, `IntakeError`,
  `TypeError`); CLI-boundary and multi-recipient trial handlers annotated with
  justified `noqa`; every `subprocess.run` given an explicit `check=`;
  `SOURCE_DATE_EPOCH` dates now timezone-aware UTC (DTZ); tuple
  `startswith`/`endswith` merges, a collapsed nested `if`, a direct boolean
  return, `next()` over `[0]`, and unused-unpack renames. Verified green:
  `uvx ruff check src scripts tests` and the full suite (643 passed) afterwards.

- **`.claude/README.md` and its AGENTS described a directory that is not this
  one.** Both called themselves local-only files under another lane's
  `projects/ongoing/File_Types/` path, marked "never commit", while being tracked in
  this repository — and both listed a `.cc-writes/` subdirectory this folder does not
  have. Both now describe what is on disk. The guard that walks every tracked text
  file checks names, not claims; a listing nobody verifies is precisely the stale
  claim these guides exist to prevent.

- **`docs/manuscript/MANUSCRIPT_STATUS.md` named a resolver this repository does not
  have.** It called `docs/manuscript/` both the canonical location and its own
  "legacy fallback", resolved by `infrastructure.core.project_paths.resolve_manuscript_dir`
  — a module from the docxology template the project deliberately does not import
  (root `AGENTS.md`). It now names `docxplus.project_paths.source_manuscript_dir()`,
  the resolver the renderer and the tests actually call.

### Changed

- **The lint gate still ran an unpinned ruff.** Pinning `ruff==0.16.5` in the `dev`
  extra covered `uv run ruff`, but CI kept invoking `uvx ruff check src scripts
  tests`, which resolves the newest release whatever the extra pins — the drift the
  pin existed to stop. The gate now runs the pinned ruff out of the venv
  (`.venv/bin/python -m ruff check src scripts tests`), so CI and a local checkout
  judge the same code, and a bump is one deliberate edit in one place.

- **CI's action pins are current.** `actions/checkout` v4 → v7 and
  `astral-sh/setup-uv` v3 → v10.3.2. The runner interpreter, the dependency floors
  in `pyproject.toml`, and `uv.lock` are unchanged: a lockfile moved forward without
  the suite re-run against it is a claim, not a check.

- **`pack_project` accepted trees whose inflated size `unpack_project` refuses**
  (a limitation recorded in TODO since v1.0.0). Packing ran no size accounting, so
  a tree over the decompression-bomb cap sealed cleanly into a signed, validated
  document whose payload could never be extracted — the failure surfaced at read
  time on another machine instead of at authoring time where the cause was.
  `pack_project` now measures what it would actually carry (after policy
  exclusions and symlink refusal) against the same cap `unpack_project` enforces,
  raises `ProjectPackError` naming the heaviest members when over it, and accepts
  `max_uncompressed=N` so a deliberately larger budget is explicit at both ends
  of the round trip. Contract restated in `docs/format-spec.md` §8.1; pinned by
  pack-side tests in `tests/test_payloads.py`, including the symmetry property:
  whatever pack accepts under N, unpack accepts under the same N.

## [1.0.1] — 2026-08-17

### Fixed

- **The package was not installable.** `pip install docxplus` reported success and
  left nothing importable: the modules lived in `src/` as flat top-level files that
  no wheel shipped, `[tool.uv] package = false` kept it out of any build, and the
  console script crashed on `from docxplus_cli import main`. Anyone who installed
  v1.0.0 got an empty package, which the tests never caught because they ran from a
  checkout with `src/` on the path — the one configuration where it worked.

### Changed

- Modules moved under a real `docxplus` package and now import each other
  relatively, so the layout is relocatable and a checkout behaves like an install.
  Flat imports (`import crypto`) become `from docxplus import crypto`.
- The CLI moved into the package as `docxplus.cli`; invoke it with
  `python -m docxplus.cli`, or through the `docxplus` console script.
- `project_root()` finds the checkout by looking for it rather than by counting
  parent directories, which is what broke when the modules gained a level.
- Coverage now follows the CLI into the subprocesses that exercise it. Measuring the
  parent only, the most end-to-end-tested module in the repository reported 0%.

## [1.0.0] — 2026-08-17

First stable release. Cleared every category-A and category-B blocker from the
publication gate; see `docs/redteam-audit.md` v1.0.0 for the ten findings.

### Security

- **The MCE channel emitted schema-invalid markup** — `<mc:AlternateContent>` landed
  after the body-level `<w:sectPr>`, violating `CT_Body`, on the one channel that
  writes into the main story part. Insertion moved before the sectPr; the fallback is
  now empty, so concealing a module adds no visible paragraph.
- **The builder emitted packages its own reader rejected** as zip bombs, making
  compressible payloads above 1 MiB unrecoverable through the public API.
- **`open_nested` had no depth cap on the ODT side**, so one hop reset the OPC
  matryoshka budget.
- **The transparency log had no consistency proof**, so append-only was unverifiable:
  an operator could drop an entry and re-sign. `consistency_proof` /
  `verify_consistency` close it, with `--consistent-with` and `--emit-proof`.
- `verify_reproduction` no longer reports `verified: True` for a module carrying no
  attestation.

### Added

- `docxplus verify` — the authenticity command. Checks signature, package binding, and
  co-signer policy, and **exits nonzero without `--expected-key`**, because integrity
  is not authenticity.
- `--kdf {scrypt,argon2id,pbkdf2}` on both build commands. Argon2id had been documented
  in the present tense while no code path could produce it.
- The stego carrier is now inserted as a `<w:drawing>`, so the figure the channel
  claims the document displays is actually displayed.

### Fixed

- Evaluation prose claimed the dossier "exercises every operational mode"; coverage is
  now derived into tokens and states exactly what the generated table shows.
- Cookbook recipe 10 claimed a signed ODT manifest its code could not produce; two
  sections were numbered 10; the README claimed one script builds every recipe.

## [0.7.0] — 2026-08-16

### Security

- **Critical — the signature bound filenames, not the part graph.** `_compute_surface_digest`
  selected the signed surface by name prefix, while OPC resolves the rendered document through
  the officeDocument *relationship*. An attacker could add a second document part, repoint that
  relationship, and leave every signed byte untouched: `verify_provenance(expected_public_key=…)`
  returned true while a renderer displayed attacker text. The digest now binds every part, the
  content-type map, and every relationship edge.
- **High — `pack_project` silently dereferenced symlinks**, embedding the target's bytes under
  the link's name. Symlinks are refused unless `follow_symlinks=True` is passed explicitly.
- **High — the ODT reader accepted duplicate and colliding entry names**, letting a signed `.odt`
  carry two `content.xml` streams. Both checks ported from the OPC reader.
- **High — `pack_project` was never deterministic**: `tar.gzip_mtime = 0` set an attribute
  `TarFile` does not define, so the gzip header carried wall-clock time. Now gzipped explicitly
  with `mtime=0`.

### Added

- `.docxplus` / `.odtplus` extensions. Every export writes the document under both its surface
  and its docxplus name, byte-identical (`src/docxplus/fileext.py`).
- ODT intelligence layer parity: `add_project`, `add_nested`, `verify_reproduction`, `reproduce`,
  and `open_document` profile dispatch (`src/docxplus/odt_container.py`).
- ODF threat intake: `intake.scan_odt` / `safe_open_odt`, CLI `docxplus odt-scan`.
- `scripts/06_project_roundtrip.py` — 18 invariants carrying a project through both containers.
- CLI: `odt-build`, `odt-inspect`, `odt-extract`, `odt-validate`, `odt-scan`, `analyze-carrier`,
  `transparency-append`.
- Project payloads preserve the executable bit and empty directories.

### Changed

- Project renamed to **docxplus** throughout.
- The living manuscript now carries *this* repository rather than an external exemplar at a
  hardcoded absolute path, which made the "carries its own source" claim false off one machine.
- Release metadata (`pyproject.toml`, `CITATION.cff`, `codemeta.json`, `.zenodo.json`) is version
  -consistent, enforced by a test.

## [0.6.x] — earlier

Transparency-log signed tree heads; chi-squared steganalysis; ODT intelligence layer;
OPC signature-coverage guard; scrypt memory ceiling; VSS downgrade refusal. See
`docs/redteam-audit.md` v0.6–v0.6.3.
