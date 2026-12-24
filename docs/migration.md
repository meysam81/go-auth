# Migration guide

What an application that uses this library changes when it moves to a newer version.

## Between prereleases

### `amr`: `fed` is classified, and `Factor` names its credential kind

`amr.Standard()` classifies `fed` as a federated sign-in backed by `FederatedInput`. If your
application gives `fed` another meaning, reclassify it: `amr.Standard().With("fed", yourFactor)`; the
zero `Factor` makes it count for nothing, as before.

`amr.Factor` has a third field, `Input`: use keyed literals, and set `Input` on your own methods before
they can back a session.
