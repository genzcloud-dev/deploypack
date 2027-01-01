<div align="center">

# DeployPack

**Clean deployment ZIPs. No surprises.**

A small, open-source CLI by GENZCLOUD for anyone deploying websites or sharing project archives.

[GENZCLOUD](https://genzcloud.site/) · [Documentation](https://docs.genzcloud.site/) · [MIT license](LICENSE)

</div>

DeployPack solves a familiar problem: uploading a project and discovering the archive is too large, contains local dependencies, or includes sensitive configuration. It scans a directory, shows what will be included, then creates a portable ZIP without modifying source files. No hosting account, API key or network connection is needed.

## Install

Python 3.10 or newer is required. Install from a checkout of this repository:

```sh
python -m pip install git+https://github.com/genzcloud-dev/deploypack.git
deploypack --version
```

For an isolated install, use `pipx install .` instead. On Windows, use `py -m pip install .` if the `python` command is unavailable. On Linux/macOS, use `python3` or a virtual environment if your system Python manages its own packages.

## Quick start

**React / Vite source**, or another source project:

```sh
deploypack scan .
deploypack pack . -o project.zip --max-mb 50
```

**Static HTML or a prebuilt site** (run your own framework build first if applicable):

```sh
deploypack scan dist --mode static
deploypack pack dist --mode static -o website.zip --max-mb 50
```

For a plain HTML site, point the command at the directory containing `index.html` instead of `dist`.

Your ZIP contains the selected directory's contents at the archive root, not an extra wrapper folder. Upload the ZIP to a hosting provider that accepts deployment archives, or extract it into the provider's supported deployment directory. DeployPack does not upload, build or deploy projects itself. Hosting limits and supported formats differ.

## Commands

| Command | Purpose |
| --- | --- |
| `deploypack scan [path]` | Show selected-file count, largest files, skipped categories and warnings |
| `deploypack pack [path]` | Create a verified ZIP |
| `--mode source` | Default: omit root-level build outputs, keep source and lockfiles |
| `--mode static` | Package a chosen publish directory without omitting root-level build-output names |
| `--exclude GLOB` | Add a filename or relative-path glob; repeatable (quote globs in shells) |
| `--output FILE.zip`, `-o` | Choose destination; default is deploypack.zip in the current directory |
| `--max-mb N` | Reject the completed compressed archive above N decimal MB |
| `--json` | JSON inventory/result for scripting or CI |

Example:

```sh
deploypack scan . --exclude "*.psd" --exclude "design/*" --json
deploypack pack . --exclude "*.psd" --max-mb 50 -o release.zip
```

A nonzero exit code means the scan or packaging was blocked; normal scans and successful packaging return zero. Invalid arguments are handled by Python's standard CLI parser.

## Safety by default

- Excludes common dependencies, VCS metadata, temporary caches, local environment files, known credential files, private key extensions, archives and logs.
- Source mode also skips root `dist`, `build`, `out` and `coverage`; to package build output, pass the output directory directly with static mode.
- Symlinks, Windows reparse points and non-regular files are skipped. Windows-reserved names and case-insensitive filename collisions are rejected.
- Checks limited credential signatures in the first 1 MiB of every included file. Possible matches block packaging and report **paths, never matched values**.
- Writes a temporary archive, checks actual compressed size and CRC, then creates the destination without overwriting an existing file.
- Stable sorted paths and ZIP timestamps make unchanged files reproducibly packaged on the same compression implementation. No source file is removed or edited.

**Limitations:** these are conservative heuristics, not a full secret scanner. Do not assume an archive is secret-free; review it before uploading, particularly hard-coded credentials and custom private directories. Use `--exclude` for project-specific files. Do not run on a concurrently modified or untrusted directory, and do not treat this as a security boundary. The tool does not parse .gitignore: its explicit built-in exclusions and repeatable globs control inclusion. It does not preserve symlinks, empty directories or executable bits. The displayed uncompressed size is not a prediction of the compressed ZIP size.

## Development

```sh
python -m pip install .
python -m unittest discover -s tests -v
deploypack scan examples/static --mode static
```

No runtime dependencies beyond Python's standard library. The CI workflow checks Python 3.10 and 3.13 on Windows, Ubuntu and macOS when published and run.

## Roadmap

- Project-specific configuration and optional .gitignore support
- Provider-aware deployment presets
- More comprehensive opt-in secret scanning
- Standalone binaries and package-manager releases

Contributions and reproducible bug reports are welcome. Never include actual secrets in public issues.

Licensed under MIT. Built by GENZCLOUD for the wider developer community.
