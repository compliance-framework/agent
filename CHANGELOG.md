# Changelog

## [0.10.1](https://github.com/compliance-framework/agent/compare/v0.10.0...v0.10.1) (2026-12-18)


### Bug Fixes

* **deps:** patch OS packages in debian:bookworm-slim (DEBIAN-CVE-2025-6020, DEBIAN-CVE-2026-136270, DEBIAN-CVE-2026-150246, DEBIAN-CVE-2026-53613, and 2 more) ([#199](https://github.com/compliance-framework/agent/issues/199)) ([64ae023](https://github.com/compliance-framework/agent/commit/64ae023e1749be604f8b9f86ebbd49fda7e4c501))
* **deps:** update all non-major dependencies ([#197](https://github.com/compliance-framework/agent/issues/197)) ([2741438](https://github.com/compliance-framework/agent/commit/274143846c956920c01c576ad1ca8c4f2e5b16c4))
* **deps:** update all non-major dependencies ([#200](https://github.com/compliance-framework/agent/issues/200)) ([c2b96e4](https://github.com/compliance-framework/agent/commit/c2b96e4b3966b50968fddf60042c16835d762cc8))

## [0.10.0](https://github.com/compliance-framework/agent/compare/v0.9.7...v0.10.0) (2026-12-15)


### Features

* effectors ([#187](https://github.com/compliance-framework/agent/issues/187)) ([f354bd4](https://github.com/compliance-framework/agent/commit/f354bd4d23c7bcbc30047390070fd1429edf0edb))


### Bug Fixes

* **deps:** bump api to v0.23.0 ([#196](https://github.com/compliance-framework/agent/issues/196)) ([69562fc](https://github.com/compliance-framework/agent/commit/69562fc04e81f9467171260711aa47bb38be4788))
* **deps:** bump api to v0.23.0-rc3 ([#190](https://github.com/compliance-framework/agent/issues/190)) ([918ef42](https://github.com/compliance-framework/agent/commit/918ef42bf037b2ad40b0284b9f95db07ad1f8f04))
* **deps:** patch OS packages in debian:bookworm-slim (DEBIAN-CVE-2025-6020, DEBIAN-CVE-2026-136270, DEBIAN-CVE-2026-53613, DEBIAN-CVE-2026-53615, and 1 more) ([#192](https://github.com/compliance-framework/agent/issues/192)) ([f0a7719](https://github.com/compliance-framework/agent/commit/f0a7719e5085ec928f9ad6e46e836b2178a4ad0e))
* **deps:** update all non-major dependencies ([#193](https://github.com/compliance-framework/agent/issues/193)) ([67fbfd0](https://github.com/compliance-framework/agent/commit/67fbfd05427d905ea23b6227714fe351012b88a7))
* **deps:** update security fixes (gomod) [security] ([#194](https://github.com/compliance-framework/agent/issues/194)) ([e78f36b](https://github.com/compliance-framework/agent/commit/e78f36b813b53f0a90243c3dfa0ec8bd0b0597f0))
* **effector:** rename nul.go so the module can be zipped ([#189](https://github.com/compliance-framework/agent/issues/189)) ([a4259c7](https://github.com/compliance-framework/agent/commit/a4259c76d9f42a95cfeb91979e80e66566fe3b13))

## [0.9.7](https://github.com/compliance-framework/agent/compare/v0.9.6...v0.9.7) (2026-12-02)


### Bug Fixes

* **deps:** bump api to v0.22.5 ([#155](https://github.com/compliance-framework/agent/issues/155)) ([9b325d6](https://github.com/compliance-framework/agent/commit/9b325d63ecb9a809b4d57ecd8eb9efd1d6fdfcbb))
* **deps:** bump api to v0.22.6, gooci to v0.0.12 ([#179](https://github.com/compliance-framework/agent/issues/179)) ([afa1396](https://github.com/compliance-framework/agent/commit/afa1396f89b076efca14dc3176f047331d193ce9))
* **deps:** patch OS packages in debian:bookworm-slim (DEBIAN-CVE-2025-6020, DEBIAN-CVE-2026-85091) ([#164](https://github.com/compliance-framework/agent/issues/164)) ([5c84f87](https://github.com/compliance-framework/agent/commit/5c84f874f274a0a6932505129b7eb2581e9bb2ee))
* **deps:** patch OS packages in debian:bookworm-slim (DEBIAN-CVE-2025-6020) ([#163](https://github.com/compliance-framework/agent/issues/163)) ([f5d9f47](https://github.com/compliance-framework/agent/commit/f5d9f4720172ebb9a6a8f346e60eb75a994e649e))
* **deps:** update all non-major dependencies ([#148](https://github.com/compliance-framework/agent/issues/148)) ([7e1e23a](https://github.com/compliance-framework/agent/commit/7e1e23a44e70f0439e73db562fd0e5372ceb6d80))
* **deps:** update all non-major dependencies ([#156](https://github.com/compliance-framework/agent/issues/156)) ([4b84c3f](https://github.com/compliance-framework/agent/commit/4b84c3f1db4cdab35f427a8092296ec8d728a8f6))
* **deps:** update module github.com/klauspost/compress to v1.20.2 [security] ([#152](https://github.com/compliance-framework/agent/issues/152)) ([4c75279](https://github.com/compliance-framework/agent/commit/4c7527915ca4970474c09d769e35f5c879da1d78))
* **deps:** update module gopkg.in/yaml.v2 to v3 ([#145](https://github.com/compliance-framework/agent/issues/145)) ([7a998bf](https://github.com/compliance-framework/agent/commit/7a998bf6f59df1baf1de0c8430d42fb5e8275d25))
* **deps:** update security fixes (gomod) [security] ([#157](https://github.com/compliance-framework/agent/issues/157)) ([c0de3c5](https://github.com/compliance-framework/agent/commit/c0de3c5f15f09224837b40351f5ae09002c4c44f))

## [0.9.6](https://github.com/compliance-framework/agent/compare/v0.9.5...v0.9.6) (2026-11-02)


### Bug Fixes

* **deps:** bump api to v0.22.2, gooci to v0.0.11 ([#146](https://github.com/compliance-framework/agent/issues/146)) ([d98e161](https://github.com/compliance-framework/agent/commit/d98e161027192398e9369b4d9709511dc22b70a5))

## [0.9.5](https://github.com/compliance-framework/agent/compare/v0.9.4...v0.9.5) (2026-10-29)


### Bug Fixes

* **deps:** build with the go1.26.10 toolchain so Renovate can ship Go security fixes ([#141](https://github.com/compliance-framework/agent/issues/141)) ([8f4ec3d](https://github.com/compliance-framework/agent/commit/8f4ec3d18bc2a8060224a9089c36e32eb9cbe817))
* **deps:** bump api to v0.22.1, golang to 1.26.10 ([#142](https://github.com/compliance-framework/agent/issues/142)) ([ed2086e](https://github.com/compliance-framework/agent/commit/ed2086e35de048864beefcc41c9e867565b519b4))
* **docker:** build agent static on distroless/static and patch the custodian image ([#144](https://github.com/compliance-framework/agent/issues/144)) ([8725824](https://github.com/compliance-framework/agent/commit/87258245d82c592c1eab2f06e445ad25f3300665))
* **docker:** tag the c7n base image so Renovate can update it ([#139](https://github.com/compliance-framework/agent/issues/139)) ([b683e7f](https://github.com/compliance-framework/agent/commit/b683e7f2302f9ec0b560973e01b8d7fb67ca34b9))

## [0.9.4](https://github.com/compliance-framework/agent/compare/v0.9.3...v0.9.4) (2026-10-28)


### Bug Fixes

* **deps:** bump api to v0.22.0 ([#137](https://github.com/compliance-framework/agent/issues/137)) ([44d2f85](https://github.com/compliance-framework/agent/commit/44d2f859fc342d416c15b34b4c911c5819399869))
* **deps:** update all non-major dependencies ([#134](https://github.com/compliance-framework/agent/issues/134)) ([34a1cb9](https://github.com/compliance-framework/agent/commit/34a1cb9943a0f1e8a3f2fee6ad4556472755bbf2))
* **deps:** update module github.com/defenseunicorns/go-oscal to v0.7.2 ([#136](https://github.com/compliance-framework/agent/issues/136)) ([ef7d3a3](https://github.com/compliance-framework/agent/commit/ef7d3a370eb311431e68369a40ec663911abf3c6))

## [0.9.3](https://github.com/compliance-framework/agent/compare/v0.9.2...v0.9.3) (2026-10-14)


### Bug Fixes

* **deps:** bump gooci to v0.0.10 ([#131](https://github.com/compliance-framework/agent/issues/131)) ([41a4043](https://github.com/compliance-framework/agent/commit/41a40435b1c1f57c9727e3b0fcf4c19de0b0e582))

## [0.9.2](https://github.com/compliance-framework/agent/compare/v0.9.1...v0.9.2) (2026-10-14)


### Bug Fixes

* **deps:** bump api to v0.21.1, gooci to v0.0.9 ([#130](https://github.com/compliance-framework/agent/issues/130)) ([a2bed8a](https://github.com/compliance-framework/agent/commit/a2bed8a942ec9098784e71cfa1e359b8b59284ec))
* **deps:** update module github.com/moby/go-archive to v0.3.0 [security] ([#119](https://github.com/compliance-framework/agent/issues/119)) ([32ef3be](https://github.com/compliance-framework/agent/commit/32ef3bebcc80d83a936812b435d555a956b31ec1))
* **deps:** update module golang.org/x/crypto to v0.56.0 [security] ([#120](https://github.com/compliance-framework/agent/issues/120)) ([de4493e](https://github.com/compliance-framework/agent/commit/de4493e3dcae37680a812235c2e4375529aa4b35))
* **deps:** update module golang.org/x/net to v0.60.0 [security] ([#121](https://github.com/compliance-framework/agent/issues/121)) ([b9b6dac](https://github.com/compliance-framework/agent/commit/b9b6dac9b075d8e815da9da033192bf32cd22313))
* **deps:** update module google.golang.org/grpc to v1.83.1 [security] ([#123](https://github.com/compliance-framework/agent/issues/123)) ([41f28fb](https://github.com/compliance-framework/agent/commit/41f28fbed05c7e334d8ed19c586ddf5636840a26))
* **deps:** update module google.golang.org/grpc to v1.83.2 [security] ([#129](https://github.com/compliance-framework/agent/issues/129)) ([364df2b](https://github.com/compliance-framework/agent/commit/364df2b0f552fe2bb22ce2973c753ba183ac290e))

## [0.9.1](https://github.com/compliance-framework/agent/compare/v0.9.0...v0.9.1) (2026-10-12)


### Bug Fixes

* **deps:** bump gooci to v0.0.8 ([#117](https://github.com/compliance-framework/agent/issues/117)) ([df65caf](https://github.com/compliance-framework/agent/commit/df65caf8d7759c3abbfdfb61e9bf8076abb0231d))
