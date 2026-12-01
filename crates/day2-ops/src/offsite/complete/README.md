# COMPLETE inventory DATA

The shared encoder/comparator retains the existing format-1 marker schema and
does not add a prefix field. It compares the separately selected prefix plus
the exact full name/size inventory, canonical backup.json digest and checked
byte sum. Duplicates refuse on both sides before map insertion. backup.json is
required exactly once, and the root COMPLETE marker cannot be a data member.

Every object must be a JSON map. Duplicate decoded keys, unknown fields,
positional arrays, wrong types, nulls and trailing values refuse with fixed
errors that contain no input field, name, value or parser error chain. The
marker has a 64 MiB byte cap, the existing 32,768-file/depth-16/prefix-256
limits, and at most 98,309 accepted value nodes for the exact typed schema.
Object names are bounded to 1,024 bytes. This bounds admitted data, not every
temporary Serde allocation. The global JSON decoder is unchanged.

The ordinary producer prepares known inventory/path/size/budget checks before
token lookup or any upload. The manifest upload uses the exact captured bytes
that were hashed, not a later reopen of the pathname. After all actual member replies, their full names
and sizes must match the prepared marker before its single create-only send.
The existing no-retry and lost-acknowledgement rules remain: a remote COMPLETE
may exist while the local result is still a failure or uncertain outcome.

This codec performs no filesystem, network, clock or credential operation and
returns no authority. Marker verification does not authenticate a bucket,
object version, creator, native recipient, ACK, Known state or restore grant.
It carries no per-file digest or generation proof. Full archive verification
and a future authenticated storage reader remain separate. Native upload still
requires its genuine completion/recipient/exclusion supplier and stays closed.
