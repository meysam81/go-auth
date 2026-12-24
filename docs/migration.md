# Migration guide

What an application that uses this library changes when it moves to a newer version.

## Between prereleases

Newest first.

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
