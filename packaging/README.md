# FreeHand packaging

Builds **self-contained** Linux `.rpm` and `.deb` packages for the `freehand`
CLI.

## Why self-contained

`freehand` (PyPI name `freehand-ai`) vendors its Python dependencies under
`/opt/freehand/lib` and runs them with a Python interpreter. `anthropic` is a
mandatory dependency, and two of its transitive native wheels —
`pydantic_core` and `jiter` — ship only CPython 3.12 (`cp312`) `.so` files.
There are no `cp314` wheels for the pinned versions.

Earlier packages depended on the **host** `python3` (the `.deb` pinned
`python3 (>= 3.12), python3 (<< 3.13)`). On a host whose system `python3` is
3.14 (e.g. Fedora 44), the package installs but `import anthropic` fails with:

```
ImportError: cannot import name 'ArgsKwargs' from 'pydantic_core._pydantic_core'
```

which surfaces to users as:

```
the Anthropic provider needs the anthropic package
```

The fix is to stop depending on the host Python entirely. The build fetches
Python 3.12 via the pixi/uv toolchain and **bundles a relocatable
python-build-standalone 3.12 interpreter** inside `/opt/freehand/python`,
alongside the `cp312` dependency wheels in `/opt/freehand/lib`. The resulting
packages are fully self-contained and work regardless of the host's default
Python, so neither package declares any Python dependency.

## Layout once installed

```
/opt/freehand/python/   bundled relocatable Python 3.12 interpreter
/opt/freehand/lib/      freehand-ai + all deps (incl. anthropic, cp312 wheels)
/usr/bin/freehand       launcher -> /opt/freehand/python/bin/python3.12
```

## Building

Requirements on the build host: `uv` (from the pixi toolchain), `rpmbuild`,
`ar`, `tar`, `cp`.

```sh
./packaging/build.sh
```

Outputs land in `packaging/dist/`:

- `freehand-<version>-1.*.rpm`
- `freehand_<version>_amd64.deb`

The build downloads a python-build-standalone 3.12 runtime (~100 MB+) the first
time, via `uv python install 3.12`.

## Notes

- The `.rpm` is built with `rpmbuild -bb` and `QA_RPATHS=0xffff` to bypass
  Fedora's `check-rpaths` QA, which trips on the bundled interpreter's rpaths.
  The spec sets `AutoReqProv: no` so no Python dependency is generated.
- The `.deb` is assembled manually with `ar` (no `dpkg-deb` needed):
  `debian-binary` + `control.tar.gz` + `data.tar.gz`. The control file carries
  no `Depends:` Python line.
- Built binaries and the bundled interpreter are **not** committed to the repo;
  only this source recipe is.
