# Changelog

## [1.1.5](https://github.com/meysam81/go-auth/compare/v1.1.4...v1.1.5) (2027-01-01)


### Bug Fixes

* **webauthn:** refuse a clone that signs in at the same moment ([#196](https://github.com/meysam81/go-auth/issues/196)) ([aa10aba](https://github.com/meysam81/go-auth/commit/aa10aba2af89dfb59491b223ab98f052b95884f9))


### Build & Dependencies

* **deps:** update actions/create-github-app-token action to v3.4.0 (main) ([#181](https://github.com/meysam81/go-auth/issues/181)) ([e54dc19](https://github.com/meysam81/go-auth/commit/e54dc19281007f8812d96b731bd1fc350443554c))
* **deps:** update github/codeql-action action to v4.39.6 (main) ([#180](https://github.com/meysam81/go-auth/issues/180)) ([3fa84cc](https://github.com/meysam81/go-auth/commit/3fa84ccb7ed6ec20fce0e121f3116fe6e5ebe9c5))
* **deps:** update module golang.org/x/crypto to v0.61.0 (main) ([#182](https://github.com/meysam81/go-auth/issues/182)) ([e61770f](https://github.com/meysam81/go-auth/commit/e61770f57e88f30cab47cc9260696ebbfd7e1b34))


### CI

* open the release PR with a GitHub App token, so CI runs on it ([#122](https://github.com/meysam81/go-auth/issues/122)) ([b7a9bc8](https://github.com/meysam81/go-auth/commit/b7a9bc84f817232d4e3188674927978db563dd72))
* **renovate:** propose only patch releases for the Go floor and toolchain ([#177](https://github.com/meysam81/go-auth/issues/177)) ([b353082](https://github.com/meysam81/go-auth/commit/b353082fc722132881bd82cf7b34cd2e4255e9fa))


### Documentation

* say how to widen the passkey counter column of an older example schema ([#209](https://github.com/meysam81/go-auth/issues/209)) ([95226cf](https://github.com/meysam81/go-auth/commit/95226cfd179c66cb8889be5c506fceecfbbf4740))

## [1.1.4](https://github.com/meysam81/go-auth/compare/v1.1.3...v1.1.4) (2026-12-25)


### Bug Fixes

* **deps-security:** update module github.com/go-jose/go-jose/v4 to v4.1.6 [security] (main) ([#89](https://github.com/meysam81/go-auth/issues/89)) ([0051db7](https://github.com/meysam81/go-auth/commit/0051db77f0a322aec39a3aea7cc4eff5b89e2327))
* **deps-security:** update module golang.org/x/crypto to v0.56.0 [security] (main) ([#74](https://github.com/meysam81/go-auth/issues/74)) ([3f167ec](https://github.com/meysam81/go-auth/commit/3f167ece53afec5ac2c4cf4fface11a04492696b))
* **deps-security:** update module golang.org/x/crypto to v0.59.0 [security] (main) ([#98](https://github.com/meysam81/go-auth/issues/98)) ([58ca175](https://github.com/meysam81/go-auth/commit/58ca175e71f77f79ccbc5042fd257986a2348690))
* require Go 1.26.12 instead of the newest release ([#131](https://github.com/meysam81/go-auth/issues/131)) ([75e612c](https://github.com/meysam81/go-auth/commit/75e612ced2ba745601ac2767ea8b2e5e6110ad17))


### Build & Dependencies

* **deps:** update github/codeql-action action to v4.39.5 (main) ([#90](https://github.com/meysam81/go-auth/issues/90)) ([994ebfb](https://github.com/meysam81/go-auth/commit/994ebfb5bd6e5f959bd4ef136ec688cd3f61815f))
* **deps:** update go module directive to v1.27.5 ([7c3450a](https://github.com/meysam81/go-auth/commit/7c3450a3013852a192b47d926206a6be6e4dafa0))
* **deps:** update module github.com/coreos/go-oidc/v3 to v3.21.0 (main) ([#85](https://github.com/meysam81/go-auth/issues/85)) ([1f036a2](https://github.com/meysam81/go-auth/commit/1f036a2d1cd9b6b92f559b91ab7e391d188eae04))
* **deps:** update module github.com/coreos/go-oidc/v3 to v3.22.0 (main) ([#125](https://github.com/meysam81/go-auth/issues/125)) ([1010043](https://github.com/meysam81/go-auth/commit/1010043216318ce75f716faa58b8859ec09f57ec))
* **deps:** update module github.com/golang-jwt/jwt/v5 to v5.4.0 (main) ([#126](https://github.com/meysam81/go-auth/issues/126)) ([3c32f7d](https://github.com/meysam81/go-auth/commit/3c32f7dc279a50f694f3235119553e1150fa9bf2))
* **deps:** update module github.com/lib/pq to v1.12.3 (main) ([#86](https://github.com/meysam81/go-auth/issues/86)) ([4c46477](https://github.com/meysam81/go-auth/commit/4c4647777c9cbc13dca6bf2822f071580298f05f))
* **deps:** update module golang.org/x/oauth2 to v0.38.0 (main) ([#82](https://github.com/meysam81/go-auth/issues/82)) ([128f551](https://github.com/meysam81/go-auth/commit/128f55155cafd8c7541edd1308909b23ea8631bc))
* **deps:** update non-major dependencies (main) ([#79](https://github.com/meysam81/go-auth/issues/79)) ([2c0b567](https://github.com/meysam81/go-auth/commit/2c0b567479783c42112936a0edb9d69c6f6303a6))
* **deps:** update ossf/scorecard-action action to v2.6.0 (main) ([#87](https://github.com/meysam81/go-auth/issues/87)) ([cd78942](https://github.com/meysam81/go-auth/commit/cd78942a9228e93fbe16e03a7391ad8b932e48b1))
* **deps:** update pre-commit hook reteps/dockerfmt to v1 (main) ([#110](https://github.com/meysam81/go-auth/issues/110)) ([ed98abe](https://github.com/meysam81/go-auth/commit/ed98abe4737e2527be4cbc882d197c65647a31d3))
* **deps:** update pre-commit hooks (main) ([#105](https://github.com/meysam81/go-auth/issues/105)) ([3123148](https://github.com/meysam81/go-auth/commit/3123148142c324fc0cde4f891122c54d81bc707c))
* **deps:** update pre-commit hooks (main) ([#119](https://github.com/meysam81/go-auth/issues/119)) ([e814f20](https://github.com/meysam81/go-auth/commit/e814f205c2f1d7de32d37103c3f6d2422b83411f))


### Chores

* **pre-commit:** freeze hooks to commit SHAs ([#100](https://github.com/meysam81/go-auth/issues/100)) ([712f24d](https://github.com/meysam81/go-auth/commit/712f24daae54292cc035e17df630375e08eff8d4))
* **renovate:** never raise the go directive ([#129](https://github.com/meysam81/go-auth/issues/129)) ([bd944af](https://github.com/meysam81/go-auth/commit/bd944afcfc555ec599debcf785dd36d61b3e6595))


### CI

* add the ci-gate job the ruleset requires on main ([#75](https://github.com/meysam81/go-auth/issues/75)) ([a8771cd](https://github.com/meysam81/go-auth/commit/a8771cdea2fd5cc255621d14b88d0bd2dd8fdf59))
* dispatch the v2 nightly from the default branch ([#69](https://github.com/meysam81/go-auth/issues/69)) ([3e04105](https://github.com/meysam81/go-auth/commit/3e041059a042de96a8282244e386886b5e34fafe))
* move to golangci-lint 2.16 and clear its findings ([#158](https://github.com/meysam81/go-auth/issues/158)) ([0fb0e49](https://github.com/meysam81/go-auth/commit/0fb0e49f23514a0ba9bf4228ec22b621dd22a923))
* **renovate:** ignore the examples' replaced self-require ([#156](https://github.com/meysam81/go-auth/issues/156)) ([591bc5b](https://github.com/meysam81/go-auth/commit/591bc5bd768fcc2218b0d3d64df2568498f866a5))
* run CI and releases on v1, and let Renovate update v2 ([#62](https://github.com/meysam81/go-auth/issues/62)) ([c62904f](https://github.com/meysam81/go-auth/commit/c62904f493e5c43169c429d28c83cc4306ae9b13))
* Scorecard, the weekly mutation dispatch, and library-minded Renovate ([#73](https://github.com/meysam81/go-auth/issues/73)) ([1d1078b](https://github.com/meysam81/go-auth/commit/1d1078bc560a6853906a514fd5e8b67c1769ec09))


### Documentation

* cut the v1 CLAUDE.md to maintenance rules and drop ROADMAP.md ([#84](https://github.com/meysam81/go-auth/issues/84)) ([735783b](https://github.com/meysam81/go-auth/commit/735783b50c2ede2d40bb5f28e09cca29146e9688))
* say how to sponsor the work, and inherit the default funding file ([#117](https://github.com/meysam81/go-auth/issues/117)) ([5833a1c](https://github.com/meysam81/go-auth/commit/5833a1cf6a11a5442bcc93f4407957caf1fa2245))
* v1 README header, v2 notice, and remove claims a library cannot make ([#115](https://github.com/meysam81/go-auth/issues/115)) ([b26e058](https://github.com/meysam81/go-auth/commit/b26e0581c3569352a887ecde0baa4e72898656dd))


### Tests

* **jwt:** keep the truncated and extended signing keys distinct ([#70](https://github.com/meysam81/go-auth/issues/70)) ([79a368e](https://github.com/meysam81/go-auth/commit/79a368e9ae8b4344f31bc7c75fe20704cd0891ed))

## [1.1.3](https://github.com/meysam81/go-auth/compare/v1.1.2...v1.1.3) (2026-08-25)


### Bug Fixes

* **basic:** MFA gate fails open when the Authenticator has no TOTP manager ([#55](https://github.com/meysam81/go-auth/issues/55)) ([d68aa2f](https://github.com/meysam81/go-auth/commit/d68aa2f6e6cc4a42b4a0c55ff505d4c0f846305f))

## [1.1.2](https://github.com/meysam81/go-auth/compare/v1.1.1...v1.1.2) (2026-08-24)


### Bug Fixes

* **deps:** update module github.com/coreos/go-oidc/v3 to v3.17.0 ([#24](https://github.com/meysam81/go-auth/issues/24)) ([c4d2e56](https://github.com/meysam81/go-auth/commit/c4d2e56cafed5028362cde7bb0a59a484088d97f))
* **deps:** update module golang.org/x/crypto to v0.45.0 [security] ([#22](https://github.com/meysam81/go-auth/issues/22)) ([3841f3d](https://github.com/meysam81/go-auth/commit/3841f3db4c9f078c765b47e2db7bbe0dfb81ac23))
* **deps:** update module golang.org/x/oauth2 to v0.34.0 ([#30](https://github.com/meysam81/go-auth/issues/30)) ([ae73ef9](https://github.com/meysam81/go-auth/commit/ae73ef9ec86bfa48e50d6019b9112e406e6830ee))
* **security:** harden the library against 32 audit findings ([#49](https://github.com/meysam81/go-auth/issues/49)) ([095e65f](https://github.com/meysam81/go-auth/commit/095e65fe91847b7aa2ee64ff35fe886b3c3f91ab))


### Build & Dependencies

* **deps:** pin dependencies ([#48](https://github.com/meysam81/go-auth/issues/48)) ([88acac5](https://github.com/meysam81/go-auth/commit/88acac5d5101bdabd1ce2042612ccea6048de9b3))
* **deps:** update actions/cache action to v6 ([#44](https://github.com/meysam81/go-auth/issues/44)) ([b309b68](https://github.com/meysam81/go-auth/commit/b309b68f1fe58026ed9a42f2d51c51f839dac95a))
* **deps:** update actions/checkout action to v7 ([#43](https://github.com/meysam81/go-auth/issues/43)) ([fbbdec4](https://github.com/meysam81/go-auth/commit/fbbdec48b8a1d9c9cb48e0bd3004214c40876d8d))
* **deps:** update actions/setup-go action to v7 ([#45](https://github.com/meysam81/go-auth/issues/45)) ([6126ddd](https://github.com/meysam81/go-auth/commit/6126ddd58e0427282f505e85ec47b58100fdc64d))
* **deps:** update codecov/codecov-action action to v7 ([#42](https://github.com/meysam81/go-auth/issues/42)) ([2b05b2f](https://github.com/meysam81/go-auth/commit/2b05b2fcf8b9df7d1d5ee9a6ce4232004d830bda))
* **deps:** update googleapis/release-please-action action to v5 ([#41](https://github.com/meysam81/go-auth/issues/41)) ([faea11a](https://github.com/meysam81/go-auth/commit/faea11ae5c6c3649da791a21a65cd9bc4a74f369))


### Chores

* **deps:** go mod tidy ([1bbb3d1](https://github.com/meysam81/go-auth/commit/1bbb3d1e18d4baf46cb901889ab1470c46a69c1c))
* **deps:** pre-commit autoupdate ([eb8bf11](https://github.com/meysam81/go-auth/commit/eb8bf116deb98c932d097e0b3ce0a94f37b4bd1a))
* **deps:** update actions/checkout action to v6 ([#23](https://github.com/meysam81/go-auth/issues/23)) ([d4d74cb](https://github.com/meysam81/go-auth/commit/d4d74cb80e04ff52a490881eb9b4e04125715781))
* **deps:** upgrade all dependencies at once ([#54](https://github.com/meysam81/go-auth/issues/54)) ([04b479f](https://github.com/meysam81/go-auth/commit/04b479fdd122ae811a1629343a3d2de00d89de0e))
* **docs:** add additional badges ([fed2606](https://github.com/meysam81/go-auth/commit/fed2606c25b97808ed2867666b98ae5b2f543bdd))
* **renovate:** extend my own base ([1241f3e](https://github.com/meysam81/go-auth/commit/1241f3e9663baaf9255adc60052338816f14dbae))


### CI

* **merge-queue:** trigger on merge_group and document the queue setup ([#51](https://github.com/meysam81/go-auth/issues/51)) ([c2d944c](https://github.com/meysam81/go-auth/commit/c2d944c82aa85d02e228891d52bacfa373ca21f7))
* **release:** drive release-please from a manifest config ([#53](https://github.com/meysam81/go-auth/issues/53)) ([2e0c48c](https://github.com/meysam81/go-auth/commit/2e0c48c765480947a7ffd27a018a3c0c53333394))


### Documentation

* add comprehensive OIDC server implementation research ([#31](https://github.com/meysam81/go-auth/issues/31)) ([05a9682](https://github.com/meysam81/go-auth/commit/05a96829f3053b45d8c0f40dfd2cb1a0dd97e455))
* add comprehensive product roadmap ([74d481a](https://github.com/meysam81/go-auth/commit/74d481af66f4855197438bc80178250cfa1844ed))
* update CLAUDE.md with current release version and complete example ([#26](https://github.com/meysam81/go-auth/issues/26)) ([6966ac4](https://github.com/meysam81/go-auth/commit/6966ac4178d557a1603f2cde5c495d994763e7d4))

## [1.1.1](https://github.com/meysam81/go-auth/compare/v1.1.0...v1.1.1) (2025-11-19)


### Bug Fixes

* add funding ([7a71cb3](https://github.com/meysam81/go-auth/commit/7a71cb327e6d07d8fa8cea470f9612a2cf32982d))
* **deps:** update go mods ([44234b3](https://github.com/meysam81/go-auth/commit/44234b3582be5c91e20f1b9b755bb4c1b04a82d1))
* **dev:** add prettier to pre-commit ([2779c5d](https://github.com/meysam81/go-auth/commit/2779c5d1194632333170cb9f5bd2ec2cb4168af7))
* **docs:** update roadmap ([7bff778](https://github.com/meysam81/go-auth/commit/7bff7788197449ff31ce31b35c5c0332d62a127e))
* remove lowercase claude ([2c97b67](https://github.com/meysam81/go-auth/commit/2c97b67da15e9e112162518b91ee0d8681ac255f))

## [1.1.0](https://github.com/meysam81/go-auth/compare/v1.0.1...v1.1.0) (2025-11-19)

### Features

- **docs:** Improve README documentation and setup instructions ([#18](https://github.com/meysam81/go-auth/issues/18)) ([08c36ec](https://github.com/meysam81/go-auth/commit/08c36ec3d3a694c0d4ef37c389ddb397e35dbb8e))
- Implement authentication flow helpers and TOTP ([#15](https://github.com/meysam81/go-auth/issues/15)) ([eb07702](https://github.com/meysam81/go-auth/commit/eb077029e83a1c115c0efc98ca0a79a0ac7b079e))

## [1.0.1](https://github.com/meysam81/go-auth/compare/v1.0.0...v1.0.1) (2025-11-15)

### Bug Fixes

- **deps:** update module github.com/go-webauthn/webauthn to v0.15.0 ([#6](https://github.com/meysam81/go-auth/issues/6)) ([8961440](https://github.com/meysam81/go-auth/commit/89614406f76b022e140a42c886ab907fa31cd1a2))
- **deps:** update module golang.org/x/crypto to v0.44.0 ([#7](https://github.com/meysam81/go-auth/issues/7)) ([8a5a66c](https://github.com/meysam81/go-auth/commit/8a5a66c162ed7cc32fb8373c0fb35d221e59f826))
- **deps:** update module golang.org/x/oauth2 to v0.33.0 ([b95f7d3](https://github.com/meysam81/go-auth/commit/b95f7d35059a67722beae56c8853e5ada2f589a9))

## 1.0.0 (2025-11-15)

### Features

- add comprehensive audit logging interface ([9137904](https://github.com/meysam81/go-auth/commit/9137904c8c5b62af40678b3147d2c9ad02fb1dd0))
- add reusable Go authentication library ([#1](https://github.com/meysam81/go-auth/issues/1)) ([720cc10](https://github.com/meysam81/go-auth/commit/720cc10be35922609919c0850a5b3d771de143e7))

### Bug Fixes

- resolve all golangci-lint issues ([a6d0d68](https://github.com/meysam81/go-auth/commit/a6d0d686bbea420b1411a74f5e9a20e17ce0344e))
