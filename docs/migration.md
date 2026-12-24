# Migration guide

What an application that uses this library changes when it moves to a newer version.

## Between prereleases

Newest first.

### `webauthn`: a logger, a confirmation state, and stricter ceremonies

`webauthn.Config.Audit` is required: `New` fails without it. Pass `audit.NewSlog(logger)`, your own
`audit.Logger`, or `audit.Discard()`.

In your credential store:

- Add a column for `Credential.Confirmation` and write 1 (`Confirmed`) for every credential already
  stored, or 2 (`Unconfirmed`) for one you know was created with `Conditional: true`. A credential read
  back with 0 is a store fault and fails its ceremonies, so backfill before the new version serves
  traffic. Write the field in `Insert`, read it in `List`, and never write it in `RecordAssertion`.
- In `RecordAssertion`, add `uv_initialized = CASE WHEN :uv = 1 THEN 1 ELSE uv_initialized END`. Never
  assign the value: a later assertion would undo an earlier one.
- `RecordAssertion` writes `u.Version` as it is given. It is no longer always `CurrentVersion`, so a
  store that writes that by itself must stop: an imported credential (`ImportedVersion`) with a non-zero
  counter keeps its version when an assertion claims backup eligibility.
- `MarkCloneSuspected` gets a context that the end of the request does not cancel and that ends after ten
  seconds. Pass it to your database. When the assertion runs in a transaction, begin that with a context
  that outlives the request: `database/sql` rolls back one whose context ends.
- Run `webauthntest.Suite`: it checks the first three.

What changes without a compile error:

- `Verified.Methods` holds `mfa` only when the stored `UVInitialized` was already true. A key registered
  without user verification yields one factor until it has been used once as a second factor begun with
  `TrustUserVerification`, which you set only when you verified another factor, such as the password, in
  the same exchange.
- A passkey created with `Conditional: true` is stored `Unconfirmed`. Its assertions verify, but
  `FingerprintInputs` answers it as suspended. Until sessions are built on that answer, read
  `Confirmation` from your store before you accept its sign-in (`Verified` does not carry it), and set it
  to `Confirmed` only after a step-up and an assertion of that same passkey.
- A backup-eligible credential is no longer marked for its counter. A mark already set stays until you
  clear it. A synced passkey imported with a non-zero counter stays judged as bound to its device, so it
  can still be marked.
- A registration with any attestation but `none` is refused, except packed self attestation with a zero
  AAGUID. An RSA key under 2048 bits is refused at registration.
- Origins are compared byte for byte. `New` refuses one that no browser sends, so remove a default port
  from your configuration: `https://example.com:443` becomes `https://example.com`. A client that is not
  a browser must send the origin exactly as you configured it.
- Client code must send unpadded base64url in every member of the response.
  `PublicKeyCredential.toJSON()` does (measured with Chrome 158). An encoder of your own must drop the
  `=` padding, use `-` and `_`, and add no line breaks.
- An RSA key over 8192 bits is refused at registration, and a stored one at its next assertion.
- `Subject.ID`, and the subject given to `BeginSecondFactor`, are at most 255 bytes.
- A conditional registration that is open during the upgrade is refused once; the browser offers it
  again.

### `authtest`: one package per suite

| Before                                                                                    | After                                                                                                                                                |
| ----------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| `authtest.FlowStoreSuite(newStore)`                                                       | `flowtest.Suite(flowtest.Harness{New: newStore, Atomic: []string{"Put", "Take"}})`                                                                   |
| `authtest.WebAuthnStoreSuite(authtest.WebAuthnHarness{NewStores: ..., NewSubject: ...})`  | `webauthntest.Suite(webauthntest.Harness{New: ..., NewSubject: ..., Atomic: []string{"Insert", "RecordAssertion", "MarkCloneSuspected", "Ensure"}})` |
| `authtest.NewMemoryFlowStore()`                                                           | `flowtest.NewMemoryStore()`                                                                                                                          |
| `authtest.NewMemoryWebAuthnStore()`, `authtest.MemoryWebAuthnStore`                       | `webauthntest.NewMemoryStore()`, `webauthntest.MemoryStore`                                                                                          |
| `authtest.NewAuthenticator`, `Authenticator`, `AuthenticatorConfig`, `Ceremony`, `Tamper` | the same names in `webauthntest`                                                                                                                     |
| `authtest.FillNonZero`                                                                    | removed; the suites fill records themselves                                                                                                          |

Name a method in `Atomic` only when your store runs it as one statement or one script. For any other,
give `Seam`: a constructor of a store that calls `between` after the method's first data access and
before its second. Give each store a pool that already holds 32 open connections.

In your credential store: refuse a zero `u.At` in `RecordAssertion` and a zero `at` in
`MarkCloneSuspected`, with an error that matches no sentinel and without a write. The suite now checks
both, that an assertion never clears a clone mark, that a mark never rolls back an assertion, and that
one subject cannot mark another's credential. Credential IDs, like flow ids and kinds, compare as bytes:
the suites store pairs that differ only in letter case, in their last byte or in length.

### `store`: the flow store takes the clock and the kind

| Before                               | After                           |
| ------------------------------------ | ------------------------------- |
| `Put(ctx, id, f)`                    | `Put(ctx, id, f, now)`          |
| `Take(ctx, id)`                      | `Take(ctx, id, kind, now)`      |
| `authtest.NewMemoryFlowStore(clock)` | `authtest.NewMemoryFlowStore()` |

In your store: drop its clock and compare with `now`; add `AND kind = :kind` to the `UPDATE` of `Take`;
refuse a zero `now` in both methods, and in `Put` an empty id, one over 255 bytes, one that is not UTF-8
or holds NUL, and an empty kind. An id stays held until its flow expires, consumed or not, so purge with
`DELETE FROM flows WHERE expires_at < :now` and no longer delete consumed rows early. A refused `Take`
writes nothing. Run `authtest.FlowStoreSuite`: it checks the two methods. It cannot see your purge, so
test that statement yourself.

In your handlers: nothing, unless they call `Put` or `Take` themselves, which now need `now` and, for
`Take`, the kind, or replace the library's flow ids. A `Finish` refuses an id that is not 43 characters
of the base64url alphabet before it calls the store. Give flows of your own ids from `store.AppFlowID`.

`webauthn.Config.Now` now also decides when a flow expires. The stored columns, kinds and payloads are
unchanged.

### `amr`: `fed` is classified, and `Factor` names its credential kind

`amr.Standard()` classifies `fed` as a federated sign-in backed by `FederatedInput`. If your
application gives `fed` another meaning, reclassify it: `amr.Standard().With("fed", yourFactor)`; the
zero `Factor` makes it count for nothing, as before.

`amr.Factor` has a third field, `Input`: use keyed literals, and set `Input` on your own methods before
they can back a session.
