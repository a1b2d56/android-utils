# rp: the easy way to use this toolkit

`rp` sits on top of the old scripts (`BuildImage.py`, `UnpackImage.py`, which still work).
It knows which port you're working on, fixes the config for files you add, checks every
image it builds, and remembers what changed since the last build.

## Starting it

- **Double-click `rp.bat`** for a menu, or
- in PowerShell, from this folder: `.\rp status`, `.\rp build system_a`, `.\rp help`

To type plain `rp` from any folder, run this once from this folder (then open a new terminal):

```powershell
[Environment]::SetEnvironmentVariable("Path", [Environment]::GetEnvironmentVariable("Path", "User") + ";" + (Get-Location).Path, "User")
```

## The usual routine

1. Change files in the port (add an app, edit an xml, delete something).
2. `rp status`: shows, per partition, what you added/changed/removed since its last build,
   and whether the config still covers everything.
3. `rp build changed`: rebuilds only the partitions you touched (or name them:
   `rp build system_a system_ext_a`). For each one it:
   - adds config lines for new files and drops lines for deleted ones,
   - builds the image (EROFS, no AVB, same as before),
   - checks the image: every file decodes, the changed files match the folder (contents,
     owner, permissions, SELinux label), and deleted files are really gone,
   - writes `pack_output_<part>\build_info.txt` with the md5 and the list of changes.
4. Flash the images listed in the summary.

## When it says CHECK

New files get the owner, permissions and SELinux label of the files next to them, which is
what stock almost always uses. When the neighbours disagree (for example programs in
`vendor/bin/hw`, which each have their own label), `rp` stops and shows its guess, marked
`CHECK`. Either:

- run again with `--accept` to use the guess, or
- put the right lines in `config\<part>_fs_config` and `config\<part>_file_contexts` yourself.

`rp sync --dry-run` shows what it would add without changing anything.
Every time the config is changed, the previous copy goes to `config\_history\` (last 10 kept).

## Taking apps or files from a stock firmware zip

Works with full OTA zips (the ones with `payload.bin` inside).

```powershell
rp fw C:\path\firmware.zip                                   # list partitions
rp fw C:\path\firmware.zip my_stock /priv-app                # look inside one
rp fw C:\path\firmware.zip my_stock --find GlobalSearch      # search by name
rp fw C:\path\firmware.zip my_stock /priv-app/GlobalSearch --get
```

`--get` copies the folder into the right place in your port (it works out that `my_stock`
lives in `system_a\my_stock` when a port keeps its `my_*` partitions inside system) and writes the **stock** owner/permissions/labels into
the config. It never overwrites something that's already there. Partitions taken out of a zip
are kept in `firmware\` so the next look is instant; delete that folder to free the space.

Apps are usually in `my_stock`, `my_product`, `my_heytap`, `my_bigball`, `system_ext`,
`product` or `system`.

## Ports and configs

The `config\` folder belongs to one port at a time (`config\PORT.txt` says which).
`rp` refuses to build a port with another port's config, because that gives broken images.

- `rp port`: show which port is active
- `rp port other_port`: switch ports. The current port's config is parked in
  `config_saved\<port>` and the other port's is brought back if it was parked earlier. Switching back restores it exactly.

## Other commands

- `rp verify system_a`: check the last image again. Add paths to compare specific files,
  and put `!` in front of a path that must NOT be in the image.
- `rp record system_a`: for an image built before `rp` was keeping track (or with the old
  scripts), says "this image matches the folder right now" so `rp status` can track changes.
- `rp unpack image.img`: unpack an image. If that partition already has a config, it's saved
  in `config\_history\` first, because unpacking replaces it.

## Where things are

| What | Where |
| :--- | :--- |
| Built images + build_info.txt | `pack_output_<part>\` |
| Config (owner/permissions, labels) | `config\` |
| Older configs | `config\_history\` |
| Other ports' configs | `config_saved\<port>\` |
| Build records used by `rp status` | `_state\<port>\` |
| Partitions taken out of firmware | `firmware\<zip name>\` |
| Which port is active | `rp_settings.json` |
