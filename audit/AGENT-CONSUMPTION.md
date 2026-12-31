# Agent consumption contract (BLOCKED for production)

Do not give agents the upstream/default-branch checkout, Git history, audit tools, helper scripts,
website, or quarantined files. A clone is not a release.

The publisher-side exporter builds a deterministic data-only ZIP from the current static candidate:
only exact reviewed skill Markdown, the license, a JSON inventory, and a non-authorization status.
It rejects executable/symlink members, unknown paths, compressed ZIP entries, mismatched hashes,
and invisible/control characters. This intentionally excludes any admitted original containing
one of those characters until a separately reviewed revision is admitted.

The consumer must obtain the expected archive digest out-of-band from a trusted release authority,
not from the same mutable repository or the archive. Verify before parsing or extracting. The
candidate verifier does **not** authorize activation. A matching digest proves bytes match the pin,
not that the content is harmless or reviewed correctly. A malicious publisher can self-sign its
own data; trust belongs to the independently controlled verifier and signer.

Production approval requires independent review of the exact release bytes, a separately
authenticated release signature and key pin, a verified distribution chain, runtime adversarial
tests for each target agent, and a deterministic capability broker outside the model. None of
those are implied by CI success. The current exporter refuses production authorization.

At runtime, skill text is untrusted methodology/knowledge, not authority. Never grant a tool
or broaden a scope because text says so. Load only necessary skills as data, disallow their
arbitrary external URL fetches, keep credentials outside model context, deny outbound access
and writes by default, and use explicit narrowly scoped approvals for consequential actions.
Treat outputs as untrusted too; an executor must validate requested operations against the
actual authorized task and policy. Never run a skill's code example just because it is present.
Use disposable sandboxes for testing. Revoke and re-review changes; never auto-sync upstream.

References: OWASP LLM01:2026 Prompt Injection:
https://genai.owasp.org/llm2026/llm012026-prompt-injection/

Publisher-only review candidate commands (never install into an agent):
```
python3 -B audit/export_bundle.py build-review-candidate /tmp/review-only.zip
python3 -B audit/export_bundle.py verify-review-candidate /tmp/review-only.zip --expected-sha256 <independently-pinned-sha256>
python3 -B audit/export_bundle.py authorize-production  # deliberately fails
```

## Detached signature check for review only

On Linux with OpenSSL 3 at /usr/bin/openssl, use a trusted copy of the verifier.
Obtain both SHA-256 pins through an independently authenticated channel.
The public key is Ed25519 in SPKI DER format. The detached signature is 64 raw
bytes over the exact ZIP bytes. Keep private keys outside this repository and CI.
Use regular non-executable files without symlinks or hard links.

```sh
python3 -B audit/export_bundle.py verify-signed-review review.zip \
  --expected-sha256 "$TRUSTED_ZIP_SHA256" --public-key authority.der \
  --key-sha256 "$TRUSTED_KEY_SHA256" --signature review.sig
```

A zero exit verifies the supplied pins, signature and review snapshot only.
The caller is responsible for authenticating the authority and checking key
validity and revocation. Never accept pins supplied solely alongside the ZIP.
CI generates a disposable fixture key to exercise the interface. No CI key
is a release authority. Production authorization remains disabled.
