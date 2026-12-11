# MANTLE — Third-Party Licence Summary

**Version:** `1.0.0-rc.1` · **Inventory date:** 2026-12-03
**Companion document:** `docs/THIRD_PARTY_COMPONENTS.md` (full component inventory)

> This summary records licence facts as found in package metadata and upstream documentation. It is
> not legal advice and does not determine compatibility with any intended distribution or outbound
> licence. Items marked **LICENSE_REVIEW_REQUIRED** must be resolved before redistribution.

## 1. Distribution model assumption

MANTLE's repository ships its own source plus **pins** for third-party packages. Third-party code is
normally fetched by the recipient from the package registry under the upstream licence, not vendored
into MANTLE source. The one exception is the pinned MCP filesystem target, whose manifest and
lockfile are in the repository and whose `node_modules/` is installed locally (and git-ignored).

## 2. Python runtime and test dependencies (`requirements.txt`)

| Package | Pin in repo | Verified installed | Licence | Upstream |
|---|---|---|---|---|
| `fastapi` | `==0.110.0` | 0.141.1 | MIT | github.com/fastapi/fastapi |
| `uvicorn[standard]` | `==0.30.0` | 0.52.4 | BSD-3-Clause | github.com/encode/uvicorn |
| `pydantic` | `>=2.7.0,<3.0.0` | 2.13.5 | MIT | github.com/pydantic/pydantic |
| `pytest` | `==8.2.2` | 9.1.1 | MIT | github.com/pytest-dev/pytest |
| `httpx` | `==0.27.0` | 0.28.1 | BSD-3-Clause | github.com/encode/httpx |
| `mcp` | `==2.3.0` | 2.3.0 | MIT | github.com/modelcontextprotocol/python-sdk |
| `mypy` | `>=1.10.0` | 2.3.1 | MIT | github.com/python/mypy |
| `argon2-cffi` | `==23.1.0` | 23.1.0 | MIT | github.com/hynek/argon2-cffi |

**Finding (reproducibility, not licensing):** on Python 3.14 these pins are mutually unsatisfiable —
`fastapi 0.110.0` requires `starlette<0.37`, while `mcp 2.3.0` requires `starlette>=0.48` for
`python_version >= "3.14"`. The verified runtime used newer, unpinned FastAPI/Starlette. The pins
therefore do not describe the tested environment. See `KNOWN_LIMITATIONS.md` §2.

## 3. MCP SDK and MCP filesystem target

| Component | Version | Licence evidence | Status |
|---|---|---|---|
| `mcp` (Python SDK) | 2.3.0 | Package metadata: MIT | `THIRD_PARTY_LICENSE` — include MIT notice |
| `@modelcontextprotocol/server-filesystem` | 2.4.1 | `package.json` declares `"license": "SEE LICENSE IN LICENSE"`; **no `LICENSE` file is present in the published npm tarball**; upstream README §License states **MIT** | `THIRD_PARTY_LICENSE` + **LICENSE_REVIEW_REQUIRED** for redistribution |

### The filesystem package licence question (resolved as far as evidence allows)

- Package metadata ships `"license": "SEE LICENSE IN LICENSE"`, i.e. it defers to a file.
- The installed tarball contains only `package.json`, `README.md`, and `dist/` — **no `LICENSE`**.
- The upstream README shipped in the same tarball states: *"This MCP server is licensed under the MIT
  License … see the LICENSE file in the project repository."*
- `npm view @modelcontextprotocol/server-filesystem@2.4.1 license` returns the same deferral string;
  the registry repository URL is `github.com/modelcontextprotocol/servers`.

**Conclusion:** the licence **is identifiable as MIT from official upstream documentation**, but the
license text file is **not included in the artifact MANTLE installs**. Therefore:

1. Do **not** describe this component as MANTLE-owned or proprietary.
2. Ship the upstream MIT notice text (and the upstream LICENSE file from the repository, at the
   tagged version) with any distribution that includes the pinned package or installed
   `node_modules/`.
3. Keep the MANTLE-side wrapper (`tools/third_party/mcp_filesystem/package.json`,
   `package-lock.json`, `README.md`) clearly marked as third-party plumbing.

## 4. Frontend dependencies (`apps/web/package.json`)

| Package | Version | Licence |
|---|---|---|
| `next` | 13.5.6 | MIT |
| `react`, `react-dom` | 18.2.0 | MIT |
| `tailwindcss` | 3.3.5 | MIT |
| `postcss` | 8.4.31 | MIT |
| `autoprefixer` | 10.4.16 | MIT |
| `typescript` | 5.3.3 | Apache-2.0 (requires NOTICE preservation) |
| `eslint`, `eslint-config-next` | 8.53.0 / 13.5.6 | MIT |
| `jest`, `jest-environment-jsdom` | 29.7.0 | MIT |
| `@testing-library/react`, `@testing-library/jest-dom` | 14.1.2 / 6.2.0 | MIT |
| `@types/*` | pinned ranges | MIT (type definitions only) |

**Advisory status (as recorded in Phase 3.1, not re-audited in Phase 3.2):** `npm audit` reported 5
advisories (4 high, 1 critical), including a Next.js 13.5.6 Server Actions SSRF advisory. MANTLE does
not use Server Actions. Post-freeze bump tracked; **do not mutate pins inside a release freeze**.

## 5. Runtimes, model weights, and base images

| Component | Version / identifier | Licence | Distribution note |
|---|---|---|---|
| Python runtime | 3.11+ (verified 3.14.6); image `python:3.14-slim-bookworm` | PSF | Image layers carry Debian package licences |
| Node.js | 24+ (verified 24.19.0); image `node:24-bookworm-slim` | MIT | Same Debian packaging caveat |
| Ollama | host-installed, optional | MIT | Not bundled |
| Qwen2.5-3B weights | `qwen2.5:3b` | Apache-2.0 (upstream claim) | **Never auto-downloaded**; not in repository; confirm terms before bundling weights |
| SQLite | Python stdlib | Public domain | No notice obligation |
| Docker base images | see above | mixed | **TRANSFERABILITY_REVIEW_REQUIRED** if built images are distributed rather than Dockerfiles |

## 6. Bundled visual assets

No third-party icons, images, fonts, or icon fonts are present in the repository. The shield emblem
is drawn in code (`apps/web/components/ui/ShieldEmblem.tsx`); typography uses system font stacks
configured in Tailwind. No webfont licence obligation was identified.

## 7. Required notices (minimum set to preserve)

1. MIT notice for `@modelcontextprotocol/server-filesystem@2.4.1` (text from upstream repository).
2. MIT notice for `mcp` (Python SDK) and other MIT Python dependencies.
3. Apache-2.0 NOTICE for `typescript` if its binary is redistributed.
4. Apache-2.0 attribution for Qwen2.5-3B **only** if weights are redistributed (MANTLE does not).
5. Debian/PSF/MIT notices for base images **only** if images are redistributed.

## 8. Items requiring legal review

- Absence of a repository-level `LICENSE` file: no outbound licence has been assigned. Choosing one
  (proprietary, source-available, or open source) is an owner decision with legal review.
- Whether MIT/Apache notice text must accompany source-only distribution that fetches dependencies.
- Whether Docker image distribution triggers Debian/PSF notice obligations.
- Whether any dependency's terms are incompatible with the intended commercial model.
- Whether the pinned filesystem package's missing LICENSE file creates a notice-compliance gap in
  MANTLE's own distribution.
