# Changelog

## 0.1.0 (2027-01-02)


### ⚠ BREAKING CHANGES

* close what the sixth review round found in the purge of the Redis store, the example's sign-in and the stated limits ([#215](https://github.com/meysam81/go-auth/issues/215))
* close what the fifth review round found in the refetch limit, the server check and the move of old sessions ([#210](https://github.com/meysam81/go-auth/issues/210))
* close what the third review round found in sessions, the relying party and the Redis sweep ([#197](https://github.com/meysam81/go-auth/issues/197))
* close what the second review round found in the managers and the stores ([#191](https://github.com/meysam81/go-auth/issues/191))
* refuse a foreign advance, end the family on a lost re-key, keep an outage an outage ([#184](https://github.com/meysam81/go-auth/issues/184))

### Features

* **redisstore:** add flow, session and attempt stores on Redis as a separate module ([#170](https://github.com/meysam81/go-auth/issues/170)) ([ab87247](https://github.com/meysam81/go-auth/commit/ab8724792baa6042bc48dabb9dbee7c2360d9bb3))


### Bug Fixes

* close what the fifth review round found in the refetch limit, the server check and the move of old sessions ([#210](https://github.com/meysam81/go-auth/issues/210)) ([5c95711](https://github.com/meysam81/go-auth/commit/5c9571112193ce1dca5f70bf17c2bafbd6d4865b))
* close what the second review round found in the managers and the stores ([#191](https://github.com/meysam81/go-auth/issues/191)) ([329bc0d](https://github.com/meysam81/go-auth/commit/329bc0d9274e758290f32727daea1057e2fbc07a))
* close what the sixth review round found in the purge of the Redis store, the example's sign-in and the stated limits ([#215](https://github.com/meysam81/go-auth/issues/215)) ([597030a](https://github.com/meysam81/go-auth/commit/597030a063550cab4d95406237d7883a46959ec9))
* close what the third review round found in sessions, the relying party and the Redis sweep ([#197](https://github.com/meysam81/go-auth/issues/197)) ([8c25e8f](https://github.com/meysam81/go-auth/commit/8c25e8fc564a1eda5a6170f023650ad26b011473))
* **redisstore:** a clock step shorter than a day hides no session from a revoke ([#178](https://github.com/meysam81/go-auth/issues/178)) ([d4b7dcf](https://github.com/meysam81/go-auth/commit/d4b7dcf816a4e6422001e87128fb90e4b9fc0226))
* **redisstore:** a revoke of a subject cannot be starved by sign-ins from an instance ahead ([#174](https://github.com/meysam81/go-auth/issues/174)) ([6f33d5d](https://github.com/meysam81/go-auth/commit/6f33d5db82d0685b3c47449633ddfb60b0f869da))
* refuse a foreign advance, end the family on a lost re-key, keep an outage an outage ([#184](https://github.com/meysam81/go-auth/issues/184)) ([dc9de62](https://github.com/meysam81/go-auth/commit/dc9de62020732ad2d35b010a87ce964bd07c22fd))


### Build & Dependencies

* **redisstore:** require v2.0.0-alpha.6 of the library ([#198](https://github.com/meysam81/go-auth/issues/198)) ([671a854](https://github.com/meysam81/go-auth/commit/671a854e15b627bacfd7ea1c599dd3b2ad2db182))
* **redisstore:** require v2.0.0-alpha.7 of the library ([#204](https://github.com/meysam81/go-auth/issues/204)) ([498a7bb](https://github.com/meysam81/go-auth/commit/498a7bbea199f5e4a7b537791d89189eab082d9f))
* **redisstore:** require v2.0.0-alpha.8 of the library ([#212](https://github.com/meysam81/go-auth/issues/212)) ([ff423f7](https://github.com/meysam81/go-auth/commit/ff423f7fb4d3bae714800a1db6508ee354a06f6f))


### CI

* cover the Redis module with the boundary, floor and mutation gates, and open the release pull request with the app token ([#179](https://github.com/meysam81/go-auth/issues/179)) ([669c55c](https://github.com/meysam81/go-auth/commit/669c55c3a2a836cbdc4097cee1280e3d75055f52))


### Tests

* pin hostile providers, every order of Adopt, killed processes and answers that must look alike ([#213](https://github.com/meysam81/go-auth/issues/213)) ([b139ae0](https://github.com/meysam81/go-auth/commit/b139ae09b3e9caaccfab6be63a9e06aa4e0cdfea))
