#!/usr/bin/env bash
set -euo pipefail

if [[ $# -ne 1 ]]; then
  echo "Usage: $0 <version>  (e.g. $0 v0.1.0)" >&2
  exit 1
fi

VERSION="$1"
if [[ ! "$VERSION" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "Error: version must be valid semver tag like v0.1.0" >&2
  exit 1
fi

PLUGINS=(xgorm xkv xnats xoutbox xrealtime xhttp xtg xoss xmcp)

echo "Tagging root module: ${VERSION}"
git tag -a "${VERSION}" -m "Release ${VERSION}"

for p in "${PLUGINS[@]}"; do
  tag="plugins/${p}/${VERSION}"
  echo "Tagging plugin module: ${tag}"
  git tag -a "${tag}" -m "Release ${tag}"
done

echo "Done. Push tags with: git push origin ${VERSION} $(printf 'plugins/%s/%s ' "${PLUGINS[@]/%//${VERSION}}" | sed 's#//#/#g')"
