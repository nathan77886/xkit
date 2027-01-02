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

# Pre-tag consistency check: verify each plugin's required root xkit version
# is <= VERSION and already contains every imported root xkit package.
for p in "${PLUGINS[@]}"; do
  gomod="plugins/${p}/go.mod"
  req_ver="$(awk '/github\.com\/nathan77886\/xkit[[:space:]]+v/{for(i=1;i<=NF;i++) if($i=="github.com/nathan77886/xkit"){print $(i+1); exit}}' "${gomod}")"
  if [[ -z "${req_ver}" ]]; then
    continue
  fi
  highest="$(printf '%s\n%s\n' "${VERSION}" "${req_ver}" | sort -V | tail -n 1)"
  if [[ "${highest}" != "${VERSION}" ]]; then
    echo "Error: ${gomod} requires github.com/nathan77886/xkit ${req_ver} which exceeds release ${VERSION}" >&2
    exit 1
  fi
  if [[ "${req_ver}" != "${VERSION}" ]] && git rev-parse -q --verify "refs/tags/${req_ver}" >/dev/null 2>&1; then
    while IFS= read -r subpkg; do
      [[ -z "${subpkg}" ]] && continue
      if [[ -z "$(git ls-tree -d "${req_ver}" "${subpkg}")" ]]; then
        echo "Error: plugins/${p} imports github.com/nathan77886/xkit/${subpkg} which does not exist in ${req_ver}; bump ${gomod} to ${VERSION}" >&2
        exit 1
      fi
    done < <(grep -RhoE 'github\.com/nathan77886/xkit/[a-zA-Z0-9_/-]+' "plugins/${p}" --include='*.go' | grep -v '/plugins/' | sed 's#^github\.com/nathan77886/xkit/##' | sort -u)
  fi
done

echo "Tagging root module: ${VERSION}"
git tag -a "${VERSION}" -m "Release ${VERSION}"

for p in "${PLUGINS[@]}"; do
  tag="plugins/${p}/${VERSION}"
  echo "Tagging plugin module: ${tag}"
  git tag -a "${tag}" -m "Release ${tag}"
done

echo "Done. Push tags with: git push origin ${VERSION} $(printf 'plugins/%s/%s ' "${PLUGINS[@]/%//${VERSION}}" | sed 's#//#/#g')"
