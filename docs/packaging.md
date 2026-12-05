# Packaging

`packaging/jamfkit-compliance/` is a munkipkg project and a `pkgbuild` project for the same payload.

```
packaging/jamfkit-compliance/
  build-info.plist          identifier, version, install location, pkg name
  build.sh                  pkgbuild on macOS, --check anywhere
  payload/usr/local/jamfkit-compliance/filevault-compliance.sh
  scripts/preinstall
  scripts/postinstall
```

The payload script is the same file as `scripts/policies/filevault-compliance.sh`. `build.sh --check` and `jamfkit assets check` both fail if the two copies drift. On a Mac, `build.sh` copies the policy script into the payload and runs `pkgbuild`. The package id is `com.github.cyrmac.jamfkit.compliance`, version `1.0.0`, install location `/`.

`build-info.plist` uses the munkipkg keys (`identifier`, `install_location`, `name` with `${version}`, `ownership`, `suppress_bundle_relocation`). With munkipkg installed:

```bash
munkipkg packaging/jamfkit-compliance
```

Without it:

```bash
bash packaging/jamfkit-compliance/build.sh
```

The built pkg is gitignored. Sign it with your Developer ID or Jamf's package signing before you upload it to Jamf. The postinstall only `chmod`s the script and prints a line; it does not download anything.

`pkgbuild` does not exist on Linux. CI runs `build.sh --check`, which validates the plist and the layout.

Jamf policy scripts in `scripts/policies/` and extension attributes in `scripts/extension-attributes/` are standalone. Jamf stores each script as its own record, so they do not `source` a library from this repo. Upload the file contents into the Jamf script or extension attribute. Parameter 4 and onward are the Jamf script parameters (`$4`, `$5`, `$6`).
