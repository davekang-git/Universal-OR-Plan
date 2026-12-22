# Itinerary page

A passphrase-locked, mobile-friendly itinerary page served by GitHub Pages from `index.html`
on this branch. This repo is public, so it holds **no readable itinerary content and no
document IDs**: `index.html` contains only AES-GCM ciphertext (PBKDF2-SHA256, 1M iterations;
`salt.txt` is the non-secret salt, kept fixed so devices that unlocked once stay unlocked).
The source document ID, the passphrase and the mirror page's ID live in the sync task's
private instructions, never in this repo.

## Files

- `template.html` – the page: lock screen, in-browser decryption, tiles, checkmarks (per device, localStorage).
- `build.py` – parses a fresh read of the source doc, encrypts, writes `index.html`.

## Sync procedure

1. Read the source doc (content, title, modifiedTime) and write it as
   `{"modifiedTime","title","fileContent"}` JSON to a scratch file **outside this repo**.
2. `ITIN_PASSPHRASE=… python3 build.py --from <scratch file>`. It decrypts the current page,
   compares, and prints either "unchanged" (stop here) or the list of added/removed/changed items.
3. Commit and push `index.html` (Pages redeploys), republish the mirror page, delete the scratch file.

After a change to `template.html` only: `ITIN_PASSPHRASE=… python3 build.py --rebuild`.
Never commit a readable copy of the itinerary, the passphrase or the source doc's ID.

## Tile add-ons (notes, map pop-ups)

Extra notes and images for a tile (e.g. a walking-map pop-up) are stored **inside the encrypted
data** and carried over on every sync. Set them with
`ITIN_PASSPHRASE=… python3 build.py --rebuild --extras <file outside repo>.json` (format in
`build.py`'s docstring). The build prints which tile each add-on matched; one that no longer
matches a tile title is kept but not shown.
