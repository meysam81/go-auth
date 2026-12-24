# Migration guide

The guide from v1 is written before `v2.0.0`. Until then this file lists what an incompatible change
between two prereleases asks of an application.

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
