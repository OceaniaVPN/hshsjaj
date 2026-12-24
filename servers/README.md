# ZloyHapp subscription exports

This directory stores one parsed server list per subscription.

Filename format:
`<subscription-name>_<numeric-id>.txt`

- The numeric ID is assigned once by ZloyHapp and remains stable for that subscription.
- Every supported server URI occupies one line.
- A JSON with multiple server outbounds is exported as multiple URI lines in one file.
- Subsequent updates overwrite the same file, preserving its URL.
- The root files `BS.txt` and `CHS.txt` are separate existing lists and are not overwritten by per-subscription exports.

**Privacy:** server URIs include access credentials. Keep this repository private before enabling real uploads. Do not put real server links here while it is public.
