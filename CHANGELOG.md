# Changelog

## [2.0.0-alpha.9](https://github.com/meysam81/go-auth/compare/v2.0.0-alpha.8...v2.0.0-alpha.9) (2027-01-02)


### ⚠ BREAKING CHANGES

* close what the sixth review round found in the purge of the Redis store, the example's sign-in and the stated limits ([#215](https://github.com/meysam81/go-auth/issues/215))

### Bug Fixes

* close what the sixth review round found in the purge of the Redis store, the example's sign-in and the stated limits ([#215](https://github.com/meysam81/go-auth/issues/215)) ([597030a](https://github.com/meysam81/go-auth/commit/597030a063550cab4d95406237d7883a46959ec9))


### Tests

* pin hostile providers, every order of Adopt, killed processes and answers that must look alike ([#213](https://github.com/meysam81/go-auth/issues/213)) ([b139ae0](https://github.com/meysam81/go-auth/commit/b139ae09b3e9caaccfab6be63a9e06aa4e0cdfea))

## [2.0.0-alpha.8](https://github.com/meysam81/go-auth/compare/v2.0.0-alpha.7...v2.0.0-alpha.8) (2027-01-01)


### ⚠ BREAKING CHANGES

* close what the fifth review round found in the refetch limit, the server check and the move of old sessions ([#210](https://github.com/meysam81/go-auth/issues/210))

### Bug Fixes

* close what the fifth review round found in the refetch limit, the server check and the move of old sessions ([#210](https://github.com/meysam81/go-auth/issues/210)) ([5c95711](https://github.com/meysam81/go-auth/commit/5c9571112193ce1dca5f70bf17c2bafbd6d4865b))
* **examples:** nothing secret of one account stays in the page for the next person ([#206](https://github.com/meysam81/go-auth/issues/206)) ([703c038](https://github.com/meysam81/go-auth/commit/703c03848e22e54f90119bd7fc1ad43fa1291148))


### CI

* raise nine coverage floors by one point ([#211](https://github.com/meysam81/go-auth/issues/211)) ([1f79e88](https://github.com/meysam81/go-auth/commit/1f79e88a07340d150ccb04a9eaf592395f760086))


### Documentation

* name the suite of the flow store by its package in the move guide ([#205](https://github.com/meysam81/go-auth/issues/205)) ([627c390](https://github.com/meysam81/go-auth/commit/627c3907435ef324f253f8818767bc5e1b6f7f99))
* the design, the guides and the package comments follow the code ([#208](https://github.com/meysam81/go-auth/issues/208)) ([05e0752](https://github.com/meysam81/go-auth/commit/05e0752d7945325e2aab309b994ffb29e1ff507b))

## [2.0.0-alpha.7](https://github.com/meysam81/go-auth/compare/v2.0.0-alpha.6...v2.0.0-alpha.7) (2026-12-31)


### ⚠ BREAKING CHANGES

* close what the fourth review round found in the confirm path, the example's mail queue and the move guide ([#203](https://github.com/meysam81/go-auth/issues/203))

### Features

* **examples:** add the federated sign-in against the mock provider ([#201](https://github.com/meysam81/go-auth/issues/201)) ([05a57fd](https://github.com/meysam81/go-auth/commit/05a57fd12d764442aaeec71cfcd2f706f3757363))


### Bug Fixes

* close what the fourth review round found in the confirm path, the example's mail queue and the move guide ([#203](https://github.com/meysam81/go-auth/issues/203)) ([057e7b4](https://github.com/meysam81/go-auth/commit/057e7b473e69e73a8e47715d6027667446994f32))
* **sqlstore:** sweep pending authenticators that expired, and close what the last QA left open ([#200](https://github.com/meysam81/go-auth/issues/200)) ([8ca9829](https://github.com/meysam81/go-auth/commit/8ca9829f42d84d6d7173991e7f59924f20c047a9))


### Build & Dependencies

* **redisstore:** require v2.0.0-alpha.6 of the library ([#198](https://github.com/meysam81/go-auth/issues/198)) ([671a854](https://github.com/meysam81/go-auth/commit/671a854e15b627bacfd7ea1c599dd3b2ad2db182))


### CI

* the gate of a description-only run repeats the verdict of the complete run ([#202](https://github.com/meysam81/go-auth/issues/202)) ([fb17acb](https://github.com/meysam81/go-auth/commit/fb17acbab15e248c2708520bba1551db49a8d405))

## [2.0.0-alpha.6](https://github.com/meysam81/go-auth/compare/v2.0.0-alpha.5...v2.0.0-alpha.6) (2026-12-30)


### ⚠ BREAKING CHANGES

* close what the third review round found in sessions, the relying party and the Redis sweep ([#197](https://github.com/meysam81/go-auth/issues/197))
* **session:** the multi-factor mark leaves with the passkey that backed it ([#195](https://github.com/meysam81/go-auth/issues/195))
* close what the second review round found in the managers and the stores ([#191](https://github.com/meysam81/go-auth/issues/191))
* refuse a foreign advance, end the family on a lost re-key, keep an outage an outage ([#184](https://github.com/meysam81/go-auth/issues/184))
* **oauthrs,hydra:** close the gaps a review found at the HTTP edge ([#172](https://github.com/meysam81/go-auth/issues/172))
* judge what a store, a key or a caller hands over before trusting it ([#171](https://github.com/meysam81/go-auth/issues/171))

### Features

* **challenge:** add second-factor and step-up challenges with budgets and the suite that proves their store ([#165](https://github.com/meysam81/go-auth/issues/165)) ([d974d48](https://github.com/meysam81/go-auth/commit/d974d48f5b2493fcc1cbc9da535d66e14f38b3dc))
* **examples:** add the complete runnable example on sqlstore ([#188](https://github.com/meysam81/go-auth/issues/188)) ([2aa0873](https://github.com/meysam81/go-auth/commit/2aa0873007207e8fe5cc53c0da334a893cc15864))
* **hash:** add argon2id password hashing with a bcrypt importer and equal-cost verification ([#154](https://github.com/meysam81/go-auth/issues/154)) ([2b769ea](https://github.com/meysam81/go-auth/commit/2b769ea23c1c0b335d99837a965c1ab4f2c719ac))
* **httpmw:** add the session cookie, origin guards, client address and authentication middleware ([#166](https://github.com/meysam81/go-auth/issues/166)) ([f84a39f](https://github.com/meysam81/go-auth/commit/f84a39f66e71825b5c08146ee2db6300c6fd6479))
* **httpx:** add the public-address client and the pinned internal client ([#189](https://github.com/meysam81/go-auth/issues/189)) ([9d1c3b9](https://github.com/meysam81/go-auth/commit/9d1c3b9b0e4fa3429ca4cfbc8c11ea9dcee9d2c9))
* **oidcrp:** add the relying-party handshake, its presets and a mock provider that attacks it ([#190](https://github.com/meysam81/go-auth/issues/190)) ([99f4af7](https://github.com/meysam81/go-auth/commit/99f4af7366e6c89e3dbd011efebb2fd21f349519))
* **recovery:** add single-use recovery codes with keyed digests and an atomic spend ([#162](https://github.com/meysam81/go-auth/issues/162)) ([af63a2d](https://github.com/meysam81/go-auth/commit/af63a2dc8e1f16b7943bfc15ca92626134bc6c08))
* **redisstore:** add flow, session and attempt stores on Redis as a separate module ([#170](https://github.com/meysam81/go-auth/issues/170)) ([ab87247](https://github.com/meysam81/go-auth/commit/ab8724792baa6042bc48dabb9dbee7c2360d9bb3))
* **sqlstore:** add the flow and WebAuthn stores on SQLite and PostgreSQL, with their schema and migrator ([#167](https://github.com/meysam81/go-auth/issues/167)) ([b037c2c](https://github.com/meysam81/go-auth/commit/b037c2cf1b537765815d97e3c9348abc58366ea2))
* **sqlstore:** add the session and challenge stores, subject erasure and the sweep ([#175](https://github.com/meysam81/go-auth/issues/175)) ([435ff52](https://github.com/meysam81/go-auth/commit/435ff525d49e0b56cd765223a98996be2856c2f4))
* **sqlstore:** add the token, attempt, TOTP and recovery stores on SQLite and PostgreSQL ([#173](https://github.com/meysam81/go-auth/issues/173)) ([e0e13bf](https://github.com/meysam81/go-auth/commit/e0e13bf50956b121a5669a0dabc569ddf1fac38c))
* **token:** add one-time tokens and the suite that proves their store ([#161](https://github.com/meysam81/go-auth/issues/161)) ([6742c89](https://github.com/meysam81/go-auth/commit/6742c898977421929543f1cce4ba9fc6b6524cb2))
* **totp:** add TOTP enrolment and verification with a durable replay guard ([#160](https://github.com/meysam81/go-auth/issues/160)) ([b521c5f](https://github.com/meysam81/go-auth/commit/b521c5f1bf73b40bc41870b6786455a1b29cf68f))


### Bug Fixes

* close what the second review round found in the managers and the stores ([#191](https://github.com/meysam81/go-auth/issues/191)) ([329bc0d](https://github.com/meysam81/go-auth/commit/329bc0d9274e758290f32727daea1057e2fbc07a))
* close what the third review round found in sessions, the relying party and the Redis sweep ([#197](https://github.com/meysam81/go-auth/issues/197)) ([8c25e8f](https://github.com/meysam81/go-auth/commit/8c25e8fc564a1eda5a6170f023650ad26b011473))
* judge what a store, a key or a caller hands over before trusting it ([#171](https://github.com/meysam81/go-auth/issues/171)) ([2f80807](https://github.com/meysam81/go-auth/commit/2f8080743d0f02b50ad6c811bcdf99ff9187a300))
* **oauthrs,hydra:** close the gaps a review found at the HTTP edge ([#172](https://github.com/meysam81/go-auth/issues/172)) ([9f1e8a8](https://github.com/meysam81/go-auth/commit/9f1e8a83af98fcb5207c45b2fb8c63d33d3f4af5))
* **redisstore:** a clock step shorter than a day hides no session from a revoke ([#178](https://github.com/meysam81/go-auth/issues/178)) ([d4b7dcf](https://github.com/meysam81/go-auth/commit/d4b7dcf816a4e6422001e87128fb90e4b9fc0226))
* **redisstore:** a revoke of a subject cannot be starved by sign-ins from an instance ahead ([#174](https://github.com/meysam81/go-auth/issues/174)) ([6f33d5d](https://github.com/meysam81/go-auth/commit/6f33d5db82d0685b3c47449633ddfb60b0f869da))
* refuse a foreign advance, end the family on a lost re-key, keep an outage an outage ([#184](https://github.com/meysam81/go-auth/issues/184)) ([dc9de62](https://github.com/meysam81/go-auth/commit/dc9de62020732ad2d35b010a87ce964bd07c22fd))
* **session:** the multi-factor mark leaves with the passkey that backed it ([#195](https://github.com/meysam81/go-auth/issues/195)) ([7073c4f](https://github.com/meysam81/go-auth/commit/7073c4f11179b3ef8101fceebc46101acda05ab2))
* **sqlstore,authtest:** close what the race and differential reviews of the stores found ([#187](https://github.com/meysam81/go-auth/issues/187)) ([b747853](https://github.com/meysam81/go-auth/commit/b7478537f09ca46ca35224707a503190d0502e95))


### Build & Dependencies

* **deps:** port the passkeys e2e suite to chromedp 0.24 ([#159](https://github.com/meysam81/go-auth/issues/159)) ([7792f16](https://github.com/meysam81/go-auth/commit/7792f16009d33486fe484d0f07de18352f6c55f5))
* **deps:** update actions/create-github-app-token action to v3.4.0 (v2) ([#185](https://github.com/meysam81/go-auth/issues/185)) ([90d72c3](https://github.com/meysam81/go-auth/commit/90d72c34e11611e37169e84a309bd6a2418b54d3))
* **deps:** update dependency golangci/golangci-lint to v2.16 (v2) ([#186](https://github.com/meysam81/go-auth/issues/186)) ([bdf1641](https://github.com/meysam81/go-auth/commit/bdf1641cab54315f2880dafe747257c7c96ee1b6))
* **deps:** update module github.com/chromedp/cdproto to v0.161.7 (v2) ([#183](https://github.com/meysam81/go-auth/issues/183)) ([ad912d7](https://github.com/meysam81/go-auth/commit/ad912d7a43018a6f59a65624c5c3a3689f1c2b90))
* put the compiled package first in .dependency-footprint ([#155](https://github.com/meysam81/go-auth/issues/155)) ([5e7fc6d](https://github.com/meysam81/go-auth/commit/5e7fc6d45230526465c8c9bd17ce5504cf51fd40))


### CI

* close the gaps a review found in the gates ([#169](https://github.com/meysam81/go-auth/issues/169)) ([ab336fb](https://github.com/meysam81/go-auth/commit/ab336fb966c3b317d70bf50d7479bc1f49cb21fe))
* cover the Redis module with the boundary, floor and mutation gates, and open the release pull request with the app token ([#179](https://github.com/meysam81/go-auth/issues/179)) ([669c55c](https://github.com/meysam81/go-auth/commit/669c55c3a2a836cbdc4097cee1280e3d75055f52))
* release the Redis module with the release tool, after the library it requires ([#193](https://github.com/meysam81/go-auth/issues/193)) ([ba7debb](https://github.com/meysam81/go-auth/commit/ba7debbf8a9f405af44b449596f053e0b965fb15))


### Documentation

* describe the move from v1, and update the README and the security policy ([#192](https://github.com/meysam81/go-auth/issues/192)) ([5a757e0](https://github.com/meysam81/go-auth/commit/5a757e00a3512d8b80ca29135f1fccbeba02eebe))


### Refactoring

* **sqlstore:** move the helpers every store needs into the shared internal kit ([#168](https://github.com/meysam81/go-auth/issues/168)) ([e9544ea](https://github.com/meysam81/go-auth/commit/e9544eabef84d6e5befd68fd62031f7284ad1e9e))


### Tests

* **totp:** search printed errors for codes without their addresses ([#164](https://github.com/meysam81/go-auth/issues/164)) ([d243799](https://github.com/meysam81/go-auth/commit/d243799548c4db1ce8360c769b6321978c89b47d))

## [2.0.0-alpha.5](https://github.com/meysam81/go-auth/compare/v2.0.0-alpha.4...v2.0.0-alpha.5) (2026-12-25)


### ⚠ BREAKING CHANGES

* **webauthn:** required logger, counter rule, attestation rule, confirmation state, fingerprint inputs, user-verification field ([#153](https://github.com/meysam81/go-auth/issues/153))
* **hydra:** 404 handling, audience in consent; real-Hydra interop job ([#145](https://github.com/meysam81/go-auth/issues/145))
* **oauthrs:** required audience choice, introspection policy, bounded upstream calls, negative cache, nbf ([#144](https://github.com/meysam81/go-auth/issues/144))
* **authtest:** give each suite its own package and prove it with broken stores ([#142](https://github.com/meysam81/go-auth/issues/142))
* **store:** take the clock and the flow kind on every call, and add the flow id grammar ([#141](https://github.com/meysam81/go-auth/issues/141))
* **amr:** credential state with the epoch, factor inputs, fingerprint type, the federated class ([#138](https://github.com/meysam81/go-auth/issues/138))

### Features

* **amr:** credential state with the epoch, factor inputs, fingerprint type, the federated class ([#138](https://github.com/meysam81/go-auth/issues/138)) ([52063ad](https://github.com/meysam81/go-auth/commit/52063adcd669eafe2b78c6414602e3f646f6200f))
* **attempt:** add attempt budgets, the password sign-in guard and step-up marks ([#149](https://github.com/meysam81/go-auth/issues/149)) ([a93ac6b](https://github.com/meysam81/go-auth/commit/a93ac6b3a7caf69e7cc3df124cc37ce4088d62bb))
* **jwtx:** add typed token issuers and verifiers with keys bound to their algorithm ([#146](https://github.com/meysam81/go-auth/issues/146)) ([9770431](https://github.com/meysam81/go-auth/commit/977043141c44d802691635964f4638bc1bda278b))
* **oauthrs:** required audience choice, introspection policy, bounded upstream calls, negative cache, nbf ([#144](https://github.com/meysam81/go-auth/issues/144)) ([63aa701](https://github.com/meysam81/go-auth/commit/63aa701c736d6db355f3ddb59cbadb673e18e8a0))
* **session:** add families, minting, rotation with grace, re-authentication and revocation ([#148](https://github.com/meysam81/go-auth/issues/148)) ([3ea8668](https://github.com/meysam81/go-auth/commit/3ea8668963618a2ac77bf43b522564548f1d4faa))
* **store:** take the clock and the flow kind on every call, and add the flow id grammar ([#141](https://github.com/meysam81/go-auth/issues/141)) ([5ec6c96](https://github.com/meysam81/go-auth/commit/5ec6c9693505ba5ab2d1e37338837cacb71c8179))
* **webauthn:** required logger, counter rule, attestation rule, confirmation state, fingerprint inputs, user-verification field ([#153](https://github.com/meysam81/go-auth/issues/153)) ([3ca7aab](https://github.com/meysam81/go-auth/commit/3ca7aab8679499db3d76afae23fd82b8694598a3))


### Bug Fixes

* **hydra:** 404 handling, audience in consent; real-Hydra interop job ([#145](https://github.com/meysam81/go-auth/issues/145)) ([488a980](https://github.com/meysam81/go-auth/commit/488a980e491c325a1bd10695a45a6e831606f7ab))


### Build & Dependencies

* **deps:** update pre-commit hooks (v2) ([#120](https://github.com/meysam81/go-auth/issues/120)) ([1afbc19](https://github.com/meysam81/go-auth/commit/1afbc197597283d5580b4d889059acde3b564d41))


### CI

* fuzz matrix and mutation floor in the gate ([#143](https://github.com/meysam81/go-auth/issues/143)) ([ab13279](https://github.com/meysam81/go-auth/commit/ab13279fecf562a672d90cdc7fd524590b27dcab))


### Refactoring

* **authtest:** give each suite its own package and prove it with broken stores ([#142](https://github.com/meysam81/go-auth/issues/142)) ([a173739](https://github.com/meysam81/go-auth/commit/a1737399e202ac853f0a7aa95a93df760fd06455))


### Tests

* **outbound:** give each test its own transport ([#139](https://github.com/meysam81/go-auth/issues/139)) ([807c3f3](https://github.com/meysam81/go-auth/commit/807c3f3e841a1368647417f99649975f4fb207e1))

## [2.0.0-alpha.4](https://github.com/meysam81/go-auth/compare/v2.0.0-alpha.3...v2.0.0-alpha.4) (2026-12-24)


### Features

* **audit:** event vocabulary, required logger, discard, slog adapter ([#137](https://github.com/meysam81/go-auth/issues/137)) ([bc85a51](https://github.com/meysam81/go-auth/commit/bc85a51d5bd02ef75cc689a4648b3d5895dc047e))
* **keyring:** add the key ring, keyed digests, sealed values and the secret type ([#135](https://github.com/meysam81/go-auth/issues/135)) ([fefe3f3](https://github.com/meysam81/go-auth/commit/fefe3f3c019880185527ec10f553d3adbe373128))


### Bug Fixes

* **deps-security:** update module github.com/gobwas/ws to v1.5.0 [security] (v2) ([#109](https://github.com/meysam81/go-auth/issues/109)) ([6bec979](https://github.com/meysam81/go-auth/commit/6bec979fe086859cf74e4d67e65233f370ac4ac7))
* **deps-security:** update module github.com/gobwas/ws to v1.6.0 [security] (v2) ([#123](https://github.com/meysam81/go-auth/issues/123)) ([a7d611c](https://github.com/meysam81/go-auth/commit/a7d611c5c2147db965f644deda5f18c9cf38138b))
* require Go 1.26.12, the newest 1.26 patch release ([#132](https://github.com/meysam81/go-auth/issues/132)) ([ccfbf39](https://github.com/meysam81/go-auth/commit/ccfbf39ee8f4c2a4c4626fef6848da116eac70bc))
* restore Go 1.26 as the minimum version ([#127](https://github.com/meysam81/go-auth/issues/127)) ([d6d69ce](https://github.com/meysam81/go-auth/commit/d6d69cea21ae4d5890f685aa5e0a7f54c0dd5004))
* **webauthn:** refuse PRF and hmac-secret output in every Finish ([#112](https://github.com/meysam81/go-auth/issues/112)) ([2be06dd](https://github.com/meysam81/go-auth/commit/2be06ddc84ff5b20ad4c032bcbcfc04ad077e138))


### Build & Dependencies

* **deps:** update dependency golangci/golangci-lint to v2.15 (v2) ([#93](https://github.com/meysam81/go-auth/issues/93)) ([015646d](https://github.com/meysam81/go-auth/commit/015646ddf0eeb2ab48dc4f1bad24a137f60d601b))
* **deps:** update dependency zizmor to v1.33.1 (v2) ([#94](https://github.com/meysam81/go-auth/issues/94)) ([d3247d2](https://github.com/meysam81/go-auth/commit/d3247d29411e0d05b9474ee0b014a5f501177f6d))
* **deps:** update go module directive to v1.27.5 (v2) ([#95](https://github.com/meysam81/go-auth/issues/95)) ([6874136](https://github.com/meysam81/go-auth/commit/68741367cbde4cece29197a9515b1e8b71358803))
* **deps:** update module golang.org/x/vuln to v1.10.0 (v2) ([#106](https://github.com/meysam81/go-auth/issues/106)) ([cbb39d1](https://github.com/meysam81/go-auth/commit/cbb39d159890b5a339b527406b84a97c0a6fad46))
* **deps:** update module modernc.org/sqlite to v1.63.0 (v2) ([#107](https://github.com/meysam81/go-auth/issues/107)) ([71672cf](https://github.com/meysam81/go-auth/commit/71672cf0d7f9e103e3fcc5d8849ed75ffd5cf31d))
* **deps:** update non-major dependencies ([d7513ef](https://github.com/meysam81/go-auth/commit/d7513efc4439c747e98b10b482985d4b835d97fe))
* **deps:** update pre-commit hook reteps/dockerfmt to v1 (v2) ([#111](https://github.com/meysam81/go-auth/issues/111)) ([f31a050](https://github.com/meysam81/go-auth/commit/f31a050f82c52368da500e5693a0a5de0a204fdd))
* **deps:** update pre-commit hooks (v2) ([#108](https://github.com/meysam81/go-auth/issues/108)) ([9c38574](https://github.com/meysam81/go-auth/commit/9c385742890aa74441aa6b3b64369e62e537c183))
* **lint:** give each package its own import rule ([#134](https://github.com/meysam81/go-auth/issues/134)) ([6ca69fb](https://github.com/meysam81/go-auth/commit/6ca69fb95f43aa33ad13977056776f70485bf1a8))


### Chores

* ignore local tool directories ([#128](https://github.com/meysam81/go-auth/issues/128)) ([7805b95](https://github.com/meysam81/go-auth/commit/7805b95e15f10e2454db8d7e23a10742b1b16380))


### CI

* run the API comparison on the newest Go release ([#130](https://github.com/meysam81/go-auth/issues/130)) ([7c4a4f3](https://github.com/meysam81/go-auth/commit/7c4a4f38159ea2bf582f5b68c563c62e84e4c1ea))


### Documentation

* add the logo to the README ([#121](https://github.com/meysam81/go-auth/issues/121)) ([c1d5168](https://github.com/meysam81/go-auth/commit/c1d5168ef63a9dd0d765e0635ebf5e0bb0ddc9b2))
* **design:** decide the contracts of the alpha.4 slice ([#113](https://github.com/meysam81/go-auth/issues/113)) ([7096acf](https://github.com/meysam81/go-auth/commit/7096acfe0d8bd9a297e013a605ccf8cdd47d3d6c))
* **design:** replace the design with the approved v2.0.0 design ([#133](https://github.com/meysam81/go-auth/issues/133)) ([a877030](https://github.com/meysam81/go-auth/commit/a877030396e28c22c94b49a98a5ffdd09eecd26c))
* rewrite the v2 README top, add a package table, an install line and a runnable example ([#116](https://github.com/meysam81/go-auth/issues/116)) ([4a4e8a9](https://github.com/meysam81/go-auth/commit/4a4e8a9de8eb4687cc6a159d696501ec575cce26))
* say how to sponsor the work, and inherit the default funding file ([#118](https://github.com/meysam81/go-auth/issues/118)) ([97e3b77](https://github.com/meysam81/go-auth/commit/97e3b77057c13502394e386a8767a8c03c83e01a))

## [2.0.0-alpha.3](https://github.com/meysam81/go-auth/compare/v2.0.0-alpha.2...v2.0.0-alpha.3) (2026-11-15)


### Features

* **oauthrs:** challenge a request with no bearer token without an error code ([#103](https://github.com/meysam81/go-auth/issues/103)) ([4fdd2b6](https://github.com/meysam81/go-auth/commit/4fdd2b6cb1370e62977efbaec8bed3355f0ead48))

## [2.0.0-alpha.2](https://github.com/meysam81/go-auth/compare/v2.0.0-alpha.1...v2.0.0-alpha.2) (2026-11-14)


### Features

* oauthrs (OAuth resource-server helpers) and hydra (Ory Hydra admin client) ([#102](https://github.com/meysam81/go-auth/issues/102)) ([fee7c3a](https://github.com/meysam81/go-auth/commit/fee7c3adc2e73ba0fa0ba9e4f32420b7906a192e))


### Bug Fixes

* **deps-security:** update module golang.org/x/crypto to v0.59.0 [security] (v2) ([#99](https://github.com/meysam81/go-auth/issues/99)) ([57eff53](https://github.com/meysam81/go-auth/commit/57eff5316759f1aca447ba0da03404a1cab3390c))
* **webauthn:** bind a passkey assertion to its flow before the lookup ([#76](https://github.com/meysam81/go-auth/issues/76)) ([96b9b4f](https://github.com/meysam81/go-auth/commit/96b9b4f96647f4413ccbeef5c37ca772bd102cd8))


### Chores

* **pre-commit:** freeze hooks to commit SHAs ([#101](https://github.com/meysam81/go-auth/issues/101)) ([f2eb8e3](https://github.com/meysam81/go-auth/commit/f2eb8e3a646f9808ee9028233b335ba2ea16344e))
* **release:** drop the 2.0.0-alpha.1 pin ([#64](https://github.com/meysam81/go-auth/issues/64)) ([c7b92c0](https://github.com/meysam81/go-auth/commit/c7b92c05ff0e30e8b8b83476ad47335a927ed3d0))


### CI

* gate merges on one ci-gate check and run a nightly on v2 ([#68](https://github.com/meysam81/go-auth/issues/68)) ([bb68218](https://github.com/meysam81/go-auth/commit/bb682184c7b9b904744c997e13a97c9cef035d14))
* guard the exported API, the dependency footprint and the Go floor; mutation and zizmor ([#72](https://github.com/meysam81/go-auth/issues/72)) ([4d126e4](https://github.com/meysam81/go-auth/commit/4d126e4009edf025b5e5ca058964a50ea8c9f0e7))


### Documentation

* **ci:** describe the one ruleset that requires ci-gate on every branch ([#77](https://github.com/meysam81/go-auth/issues/77)) ([56e2b0b](https://github.com/meysam81/go-auth/commit/56e2b0b7302fee968d7ad8ab4efaff082ff3e261))
* cut CLAUDE.md to its essence and keep one doc per topic ([#83](https://github.com/meysam81/go-auth/issues/83)) ([eaf8322](https://github.com/meysam81/go-auth/commit/eaf83229125d3dd438d3d7efe0acc7414bfc13d6))
* **v2:** httpmw and audit move to G3 ([#67](https://github.com/meysam81/go-auth/issues/67)) ([13a56c0](https://github.com/meysam81/go-auth/commit/13a56c0145228a06ee21649774925a7da924ef30))


### Tests

* **authtest:** hold stores to the contract the library relies on ([#78](https://github.com/meysam81/go-auth/issues/78)) ([615b10b](https://github.com/meysam81/go-auth/commit/615b10b3bc49b7f6f094a4305456120e4d653a9e))
* **examples:** drive the passkeys example in Chrome; prove the conformance suites on SQLite ([#71](https://github.com/meysam81/go-auth/issues/71)) ([9e92131](https://github.com/meysam81/go-auth/commit/9e921317d2ef4e04a367f456a03c0fb9c4dc45bf))

## [2.0.0-alpha.1](https://github.com/meysam81/go-auth/compare/v1.1.3...v2.0.0-alpha.1) (2026-10-18)


### ⚠ BREAKING CHANGES

* the module path is now github.com/meysam81/go-auth/v2 and none of the v1 packages (audit, auth, middleware, provider, session, storage) exist on main. Import github.com/meysam81/go-auth from the v1 branch to keep using v1.

### Features

* v2 G1 — passkeys and security keys (webauthn, amr, store, authtest) ([#61](https://github.com/meysam81/go-auth/issues/61)) ([951e4d2](https://github.com/meysam81/go-auth/commit/951e4d2b6c2b5eabdb06264caafbdbe49992ba31))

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
