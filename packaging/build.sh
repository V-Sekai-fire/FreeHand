#!/bin/sh
# Build self-contained FreeHand .rpm and .deb packages.
#
# These packages bundle a relocatable Python 3.12 interpreter and all of
# freehand-ai's dependencies under /opt/freehand, so they do NOT depend on the
# host's system python3. This avoids the anthropic/pydantic_core ABI breakage
# seen when the host python3 is newer than 3.12 (e.g. 3.14 on Fedora 44), where
# the cp312-only pydantic_core / jiter native wheels fail to import.
#
# Requirements on the build host: uv (from the pixi toolchain), rpmbuild, ar,
# tar, cp. POSIX sh; no bashisms.
set -eu

# --- paths -----------------------------------------------------------------
HERE=$(cd "$(dirname "$0")" && pwd)
REPO_ROOT=$(cd "$HERE/.." && pwd)
BUILD_DIR="$HERE/build"
STAGE="$BUILD_DIR/stage"
OUT="$HERE/dist"

rm -rf "$BUILD_DIR" "$OUT"
mkdir -p "$STAGE/opt/freehand" "$STAGE/usr/bin" "$OUT"

# --- resolve a relocatable Python 3.12 via uv ------------------------------
PY312=$(uv python find 3.12 || { uv python install 3.12 && uv python find 3.12; })
echo "Using Python 3.12: $PY312"

# python-build-standalone root = parent of the bin/ dir holding $PY312.
PY312_REAL=$(readlink -f "$PY312")
PY_ROOT=$(cd "$(dirname "$PY312_REAL")/.." && pwd)
echo "Python root: $PY_ROOT"

# --- read the version from the source tree ---------------------------------
VERSION=$("$PY312" -c 'import sys; sys.path.insert(0,"src"); from freehand import __version__; print(__version__)')
echo "FreeHand version: $VERSION"

# --- stage: vendored dependencies (freehand-ai + deps incl. anthropic) ------
uv pip install --python "$PY312" --target "$STAGE/opt/freehand/lib" "$REPO_ROOT"

# --- stage: dereferenced copy of the Python 3.12 interpreter ---------------
cp -aL "$PY_ROOT/." "$STAGE/opt/freehand/python/"

# --- stage: launcher -------------------------------------------------------
cat > "$STAGE/usr/bin/freehand" <<'LAUNCHER'
#!/bin/sh
# FreeHand launcher: self-contained Python 3.12 + vendored packages under /opt/freehand.
exec /opt/freehand/python/bin/python3.12 -P -c 'import sys; sys.path.insert(0, "/opt/freehand/lib"); from freehand.cli import main; sys.exit(main())' "$@"
LAUNCHER
chmod 0755 "$STAGE/usr/bin/freehand"

# ===========================================================================
# Build the .rpm
# ===========================================================================
RPM_TOP="$BUILD_DIR/rpmbuild"
mkdir -p "$RPM_TOP/BUILD" "$RPM_TOP/RPMS" "$RPM_TOP/SPECS"

# QA_RPATHS=0xffff bypasses Fedora's check-rpaths QA, which trips on the
# bundled interpreter's rpaths. AutoReqProv: no (in the spec) keeps the package
# from declaring any Python dependency.
QA_RPATHS=0xffff rpmbuild -bb \
  --define "_topdir $RPM_TOP" \
  --define "version $VERSION" \
  --define "stage $STAGE" \
  "$HERE/freehand.spec"

find "$RPM_TOP/RPMS" -name '*.rpm' -exec cp {} "$OUT/" \;

# ===========================================================================
# Build the .deb manually (no dpkg-deb required)
# ===========================================================================
DEB_DIR="$BUILD_DIR/deb"
mkdir -p "$DEB_DIR"

# Installed-Size in KB (whole payload under opt + usr).
INSTALLED_SIZE=$(du -sk "$STAGE/opt" "$STAGE/usr" | awk '{t+=$1} END {print t}')
echo "Installed-Size (KB): $INSTALLED_SIZE"

# control file from the template (no Python Depends: interpreter is bundled).
mkdir -p "$DEB_DIR/control"
sed -e "s/^Version: VERSION/Version: $VERSION/" \
    -e "s/^Installed-Size: INSTALLED_SIZE/Installed-Size: $INSTALLED_SIZE/" \
    "$HERE/control.template" > "$DEB_DIR/control/control"

# md5sums for every staged file.
( cd "$STAGE" && find opt usr -type f -print0 \
    | xargs -0 md5sum ) > "$DEB_DIR/control/md5sums"

# control.tar.gz
( cd "$DEB_DIR/control" && tar --owner=0 --group=0 -czf "$DEB_DIR/control.tar.gz" ./control ./md5sums )

# data.tar.gz (payload: ./opt ./usr)
( cd "$STAGE" && tar --owner=0 --group=0 -czf "$DEB_DIR/data.tar.gz" ./opt ./usr )

# debian-binary
printf '2.0\n' > "$DEB_DIR/debian-binary"

# assemble the .deb (ar archive, members in required order).
DEB="$OUT/freehand_${VERSION}_amd64.deb"
( cd "$DEB_DIR" && ar rc "$DEB" debian-binary control.tar.gz data.tar.gz )

echo
echo "Built packages in $OUT:"
ls -1 "$OUT"
