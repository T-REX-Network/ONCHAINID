# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [3.1.0]

Fixes from OpenZeppelin's diff audit and its follow-up findings, plus trusted claim issuers, factory identity records and paged registry views. The key registry now reports the interface an implementation needs (see `IKeyRegistry` below), and a 3.0.0 deployment has no such check, so do not upgrade a 3.0.0 deployment to this release: deploy the full stack again.

### Breaking changes

- `IdentityFactory`, `ERC734Validator` and `ReputationRegistry` take no constructor arguments. Deploy each implementation, then an `ERC1967Proxy` whose constructor calls `initialize`: `IdentityFactory.initialize(authority)`, `ReputationRegistry.initialize(authority, factory)`, `ERC734Validator.initialize(authority, factory, reputationRegistry)`. `initialize` only runs while the proxy is being deployed, so a proxy deployed without init data cannot be initialized later. The validator now takes an AccessManager too, for its upgrades. Every address handed to an identity or another contract is the proxy's, never the implementation's.
- `addClaimByTrustedIssuer` is removed from `ERC734Validator`. A trusted issuer adds its claim with `addClaimTo` on its own identity (see "Added").
- A factory identity cannot be linked as a wallet of another identity (`CannotLinkFactoryIdentity`), on any link path.
- OpenZeppelin Contracts is bumped from 5.7.0-rc.0 to 5.7.0, whose `uninstallModule` calls the module's `onUninstall` without catching a revert. A module whose `onUninstall` reverts can no longer be uninstalled, and the account refuses the DELEGATECALL way out. An executor can still be disarmed by removing its MODULE key; a validator or a fallback handler stays installed. Only install modules you trust to let themselves be removed. The modules in this repository never revert in `onUninstall`.
- `revokeClaimByDigest(bytes32)` is replaced by `revokeClaim(subject, topic, data)` on `IClaimIssuer`. The struct hash revocations are keyed on is now computed on-chain, so a caller can no longer pass the digest from `getClaimHash` and get a successful transaction that revokes nothing. A caller still using the old selector reverts. The read side follows: `isDigestRevoked(bytes32)` is replaced by `isClaimRevoked(subject, topic, data)`, so checking the digest can no longer read `false` for a revoked claim. Module bundles route the new selectors instead of the old ones.
- `ClaimRevoked` now carries the claim's `subject` (indexed) and `topic`, so an indexer can tell which identity a revocation is about without recomputing struct hashes: `ClaimRevoked(bytes32 indexed claimStructHash, address indexed issuer, address indexed subject, uint256 topic, address caller)`.
- The account refuses to dispatch a call to any ERC-7579 module, installed or not, unless the account calls itself. A module reads a call from the account as the account configuring itself, so a key below MANAGEMENT must not be able to make one. MANAGEMENT reaches module settings through a self-call: `execute` on the account, with an inner `execute` that targets the module.
- An identity that uses another account's module, for example as a guardian on its RecoveryModule, keeps working: guardians approve with signatures checked through the identity's ERC-1271, and anyone may send the module call. Only sending that call from the identity itself now needs MANAGEMENT (a self-call) instead of ACTION.
- Every user operation not signed by a MANAGEMENT key needs an ACTION key, and an empty batch is rejected.
- A call from an identity to the EntryPoint needs MANAGEMENT instead of ACTION, through an executor, the KeyApprovalModule or a user operation: the EntryPoint keeps the identity's gas deposit and stake. The factory refuses a beacon implementation on another EntryPoint than v0.9 (`ImplementationEntryPointMismatch`).
- `RecoveryModule` only schedules a recovery in DEFAULT execution mode with a SINGLE or BATCH call type (`UnsupportedExecutionMode` otherwise), and refuses one that calls the account's own `execute` (`RecoveryCallsAccountExecute`), so a recovery either runs or reverts and a failed call cannot use it up.
- A cross-chain link proposal delivered with ether attached is refused (`CrossChainMessageWithValue`): the factory has no way to send it back out.
- Claim revocations are keyed on the claim's EIP-712 struct hash in the issuer's own set (`getClaimStructHash` on `ERC734Validator` computes it), not on the digest, so a revocation survives a change of the issuer's domain. Removing a claim never calls its issuer, so an issuer with a missing, malformed or gas-burning EIP-712 domain cannot make its claim unremovable.
- `getClaimIdsByTopicPaginated(topic, start, end)` is replaced by `getClaimIdsByTopic(account, topic, start, end)` on `ERC734Validator`. It takes the account explicitly; `getClaimIdsByTopic(topic)` still reads the caller's claims, unpaged.
- A call from an identity to a cross-chain gateway needs MANAGEMENT instead of ACTION, through an executor, the KeyApprovalModule or a user operation: a message the identity sends proposes wallet links in its name. A gateway counts when the factory lists it with `setOutboundGateway` or ever trusted it with `setTrustedGateway`. List every gateway identities send through on every chain where identities live. A factory without `isGateway` must not have its beacon upgraded to this implementation: deploy the full stack again.
- `createIdentity` requires the caller to be the identity's only MANAGEMENT key (single-binding types excepted), the check `createIdentityFor` already ran. Keys with other purposes may still be passed for other signers.
- Event signatures changed for indexing and audit attribution, so indexers need the new topics. A trailing `address caller` is added to `KeyAdded` (which also carries `signerData` and `clientData`), `KeyRemoved`, `ClaimAdded`, `ClaimChanged`, `ClaimRemoved`, `ClaimAddedTo`, `AccountLinked`, `AccountRevoked`, `IdentityTypePolicySet`, `IdentityTypePolicyRemoved`, `IdentityTypeModulesSet`, `TrustedGatewaySet`, `TrustedVerifierSet`, `BeaconInitialized`, `BeaconUpgraded`, `SchemaForTopicSet`, `AttesterSet`, `TopicAdded`, `TopicUpdated` and `TopicRemoved`. `DefaultSet` and `ClaimAddThresholdSet` gain `address indexed setter`, `Executed` and `ExecutionFailed` gain `address executor`, `Approved` gains `address approver`, `PendingCrossChainLinkProposed` gains `address gateway` and `bytes32 receiveId`, and `BeaconUpgraded` also gains `string version`.
- `addKey` and `removeKey` on the key registry (`ERC734Validator`) take a trailing `address caller`, which the identity passes for the events above. The identity's own `addKey`, `addKeyWithData` and `removeKey` are unchanged.
- `OwnModuleTargetBlocked` is replaced by `ModuleTargetBlocked`, and `setIdentityTypePolicy` refuses type 0 (`ZeroIdentityType`), which the factory's type record reads as "not deployed by this factory".

### Added

- `revokeSigningKey(keyHash, revokedAt)` on `IClaimIssuer`, served by `ERC734Validator`: an issuer retires a claim signing key and keeps the claims it signed that are dated strictly before `revokedAt`, stored or off-chain, so a rotation needs no claim signed again. `revokedAt` 0 keeps none, for a leaked key. Event `SigningKeyRevoked(address indexed account, bytes32 indexed keyHash, uint64 revokedAt, address caller)`, errors `SigningKeyRevokedInTheFuture` and `SigningKeyHoldsManagement`. Module bundles of identity types that issue claims route the new selector; an existing issuer installs it once as a fallback (see the README, "Rotating a claim signing key"). A contract that implements `IClaimIssuer` must add the function: `EASClaimIssuer` reverts with `EASNotSupported`. `isClaimValid` and `getClaimStatus` keep their signatures.
- Trusted claim issuers: a factory CLAIM_ISSUER identity that meets the reputation threshold adds and removes its own claims on any holder without a key grant, through `addClaimTo` and `removeClaimFrom`, both gated on a MANAGEMENT key of the issuer. A direct `addClaim` or `removeClaim` from the issuer identity still needs a claim key on the holder. Identities need the `removeClaimFrom` fallback installed.
- The factory records each identity's type at creation, write-once: `identityTypeOf(identity)` reads it, `getIdentityWithType(account)` resolves an account to its identity and type in one call, and `IdentityTypeRecorded(address indexed identity, uint256 identityType)` announces it.
- `IdentityDeployed(address indexed identity, bytes account, uint256 indexed identityType, address indexed deployer)` on the factory for every identity it deploys.
- `ClaimRemovedFrom(address indexed identity, uint256 topic, address caller)` when an issuer removes its claim from a holder with `removeClaimFrom`.
- Factory identities resolve to themselves on every resolution view (`getIdentity`, `getIdentityIncludingRevoked`, `getAccountStatus`).
- `IKeyRegistry`: the functions an identity calls on its key registry. `ERC734Validator` answers its ERC-165 id, `Identity.requiredRegistryInterface()` reports the id an implementation was built with, and `IdentityFactory` refuses a beacon implementation whose registry does not support it (`RegistryInterfaceNotSupported`).
- Registry views on `ERC734Validator` that take the account explicitly: `getKeys(account)` and `getClaimTopics(account)`, each with a paged `(account, start, end)` overload, and `getClaimIdsByTopic(account, topic, start, end)`, paged only.
- `getClaimStructHash` on `ERC734Validator`: the key claim revocations are stored under.
- `setOutboundGateway(gateway, isOutbound)` on `IdentityFactory` (admin only, event `OutboundGatewaySet`) lists a gateway identities on this chain send through, without opening `receiveMessage` to it, and `isGateway(gateway)` reports whether a call to it is management-grade.
- `CallDispatched(address target, uint256 value, bytes data, address caller)` for identity calls dispatched through the ERC-7579 execute path.
- `ModuleInstallData(uint256 moduleTypeId, address module, bytes initData, address caller)` and `ModuleUninstallData(uint256 moduleTypeId, address module, bytes deInitData, address caller)` for module lifecycle data omitted by ERC-7579 events.
- `KeyUsed(address account, bytes32 keyHash, bytes32 userOpHash)` for ERC-4337 validation attribution.

### Changed

- `IdentityFactory`, `ERC734Validator` and `ReputationRegistry` are upgradeable. Each is deployed behind an ERC-1967 proxy, initialized in the same transaction, and upgraded through UUPS (`upgradeToAndCall`), gated by the AccessManager. Their state stays in its ERC-7201 namespaces; the immutables they held (the factory's beacon, the validator's factory and reputation registry, the registry's factory) are now read from that storage or, for the beacon, computed from the proxy address. Identity addresses, the beacon address and the factory's EIP-712 domain all derive from the proxy address, so an upgrade changes none of them. The validator refuses an upgrade to an implementation that does not support `IKeyRegistry`, the interface live identities call.
- `addClaimTo` and `removeClaimFrom` on `ERC734Validator` only run through the proxy. A direct call to an implementation reverts with `UUPSUnauthorizedCallContext`.
- A stored claim signature can take up to 8,192 bytes instead of 2,048, so post-quantum signatures fit (SPHINCS-, SLH-DSA-128s, ML-DSA). See the README, "Post-quantum claim signing keys", for what to register as the key.
- Adding a claim that replaces a different claim from the same issuer and topic revokes the replaced claim on the issuer's set, as removing it already did, so the holder cannot put it back. An issuer that revokes the old claim after adding its replacement now gets `ClaimAlreadyRevoked`; revoke first, or skip the explicit revocation.
- `Identity.initialize` only runs during deployment. An EOA can no longer use the implementation as an EIP-7702 delegate, and a proxy deployed without init data can no longer be initialized later.
- Batches are decoded in memory and each call is authorized right before it runs, so a malformed batch pointer cannot hide a call's target, and a module deployed earlier in a batch is seen as one by a later call. Only the SINGLE and BATCH call types run.
- `openzeppelin-accounts` is pinned to the commit that closes OpenZeppelin's audit of `ERC7579SocialRecoveryExecutor`. Recovery signatures now also commit to the module address, so a guardian bundle is bound to one identity and one module deployment.
- README: bundlers that enforce ERC-7562 need the identity to be staked with the EntryPoint, the first stake is sent directly or through a bundler that does not enforce ERC-7562, and passkey keys need the P-256 precompile at `0x100` (RIP-7212 on rollups, EIP-7951 on L1). See "Sending user operations (ERC-4337)".
- README: ERC-1271 on identities stays plain ERC-1271 (the key signs the app's hash as is, and needs ACTION). A key shared with another account signs for both, so identities are not meant to hold assets. See "ERC-1271 signatures".
- README: `upgradeBeacon` belongs to the delayed `UPGRADER` role too, and the grant and target admin delays that protect the role only apply 5 days after they are set.
- README: a change of `IKeyRegistry` takes three steps in a fixed order, so that no identity and no factory calls a function the registry no longer has.
- README: a new chain needs the original implementation and authority addresses to keep the factory address.

### Fixed

- A verifier key is accepted only when the verifier answers exactly 32 bytes, and a `verifier || key` signer whose verifier has no code is refused at registration (`VerifierHasNoCode`).
- Removing a third party's claim no longer marks the holder's own revocation set, which could revoke a claim the holder issued about itself with the same topic and data.
- A claim-add threshold of zero is refused (`ZeroClaimAddThreshold`) instead of letting every issuer through.
- A recovery scheduled before the RecoveryModule is uninstalled can no longer execute, including after a reinstall; the account can still cancel it.
- At deploy, an Active link of the identity's own address to another identity is revoked first (`AccountRevoked`), so a deployed identity always resolves to itself.
- The trusted-issuer claim path needs a MANAGEMENT key on the issuer, not just a trusted issuer identity.
- An ACTION key can no longer link its identity's address on another chain to a different identity. The factory refuses an EVM wallet whose address is a factory identity on any chain, at delivery and on every link path (`CannotLinkFactoryIdentity`), and an identity the factory has no record of is stopped on its own chain, where the gateway call needs MANAGEMENT. An identity may still link its own address on another chain to itself.

### Removed

- Errors that nothing reverts with any more, among them `PurposeNotAuthorizedForCall`, `ValidatorModuleNotInstalled`, `KeyNotRegistered` and `KeyAlreadyHasPurpose`, and the vendored `SafeCalldataBatch` library.
- The deployment scripts (`DeployOnchainID.s.sol` and the others) and the `.env` template. Deployments are maintained outside this repository.

## [3.0.0]

ONCHAINID v3 is a ground-up re-architecture of the identity stack, developed by T-REX Network in collaboration with OpenZeppelin. The identity is no longer a monolithic ERC-734 / ERC-735 contract: it is an ERC-7579 modular smart account with ERC-4337 account abstraction support, where keys live at the account level and claims, execution rules, signature validation, and recovery are installable modules.

v3 is not storage-compatible or interface-compatible with 2.x. It is a new deployment, not an in-place upgrade of 2.x proxies. The repository is maintained at https://github.com/T-REX-Network/ONCHAINID and published as `@t-rex-network/onchainid`. Licensing remains GPL-3.0; see [LICENSE.md](./LICENSE.md) and [NOTICE.md](./NOTICE.md).

### Breaking changes

- Re-architected `Identity` into three layers: `Identity` (the deployed contract, running a single one-shot setup when its proxy is created), `SmartAccount` (the ERC-7579 modular account, gating module install and removal on the MANAGEMENT purpose and purpose-checking calls from installed executors), and `KeyManager` (a storage-less ERC-734 facade; the canonical key registry lives in the enshrined `ERC734Validator` module).
- ERC-735 claims are no longer implemented inside the identity contract. They are served by the installed `ERC734Validator` module and reached through the account's ERC-7579 fallback handler. Claim calls revert if no module is installed to answer them.
- Externalized the ERC-734 `execute` / `approve` flow into the `KeyApprovalModule` executor, which owns the execution queue, the auto-approval rules, and the execution nonce.
- Extended key purposes: MANAGEMENT (1), ACTION (2), CLAIM_SIGNER (3), ENCRYPTION (4), plus the new CLAIM_ADDER (5) and PROPOSER (6). PROPOSER is a queue-only purpose: it can queue an execution but never runs or approves one on its own.
- Replaced the `ImplementationAuthority` / `IdentityProxy` upgrade pattern with a beacon proxy per identity, deployed through CREATE3 by the factory. A given salt resolves to the same identity address on every chain following the canonical CREATE2 derivation. `initializeBeacon` verifies the derivation at setup and reverts atomically on divergent chains (zkSync Era and similar).
- Replaced `IdFactory` with `IdentityFactory`: identities are typed, each type carries an admin-registered policy (role, self-deployable flag, single-binding flag) and a default module set, and access is controlled through OpenZeppelin `AccessManager`. Two entry points: `createIdentity` (the caller deploys for themselves and is auto-linked as the first wallet) and `createIdentityFor` (role-gated deployment on behalf of another account).
- Rewrote wallet linking. Linked accounts are stored as ERC-7930 interoperable-address envelopes (chain-aware, EVM and non-EVM), linking requires a signature with nonce and expiry (`linkAccount`), accounts can be revoked (`revokeAccount`), and cross-chain links settle through trusted gateways (`settlePendingCrossChainLink`) and trusted verifiers.
- Replaced revert strings with custom errors (`Errors` library).
- Moved storage to ERC-7201 namespaced layouts across upgradeable contracts.
- Migrated the toolchain from Hardhat to Foundry (`forge`), with dependencies managed by soldeer. Solidity 0.8.30, EVM version cancun.
- Renamed the npm package from `@onchain-id/solidity` to `@t-rex-network/onchainid`.
### Added

- ERC-4337 account abstraction: identities validate `UserOperation`s through the installed validator module and can operate with bundlers and paymasters.
- ERC-7913 signers: the userOp signature wire format is `abi.encode(signer, signature)`, where a 20-byte signer is an EOA or ERC-1271 contract and a longer signer is a `verifier || key` blob. Supported key types: ECDSA, RSA, WEBAUTHN (passkeys), MODULE, ACCESS_MANAGER. This enables multi-device signing, including claim signing from passkey devices.
- Per-identity EIP-712 domains, so signatures cannot be replayed against another identity sharing the same module deployment.
- `RecoveryModule`: social recovery for identities, wrapping OpenZeppelin's `ERC7579SocialRecoveryExecutor`. Weighted guardian quorum, delayed execution, cancellable by the account or by a guardian quorum before it runs.
- `EASClaimIssuer`: a stateless `IClaimIssuer` that resolves claims by reading Ethereum Attestation Service attestations live, with an admin-managed topic-to-schema map and per-topic attester allowlists. Revocation, expiry, and wallet unlinking take effect on the next read.
- Claim lifecycle: claims carry `issuedAt` / `validUntil` validity windows, revocation is digest-based, and `getClaimStatus` returns an explicit status (Valid, BadSignature, NotYetValid, Expired, Revoked) instead of a bare boolean.
- Identity types registered at the factory: ASSET (1), INDIVIDUAL (2), CORPORATE (3), IOT (4), CLAIM_ISSUER (5), SMART_CONTRACT (6), PUBLIC_AUTHORITY (7), AI_AGENT (8).
- `ReputationRegistry`: per-identity reputation scores with per-type defaults, writable only through the REPUTATION_MANAGER role via `AccessManager`.
- `IdentityUtilities` (UUPS-upgradeable): an on-chain registry of structured claim-topic schemas (field names and types), with `FormatResolver` for the supported field formats.
- Full Foundry test suite with coverage enforced in CI.
### Removed

- `Gateway`, superseded by the AccessManager-gated factory and the trusted-gateway model for cross-chain links.
- `Verifier` base contract.
- The standalone `ClaimIssuer` implementation. Claim issuers are now regular ONCHAINID identities (type CLAIM_ISSUER) whose `isClaimValid` is served by the claims module, and `EASClaimIssuer` covers EAS-backed issuance. The `IClaimIssuer` interface remains.
- `ImplementationAuthority`, `IdentityProxy`, `Storage`, and `Version` contracts.
- Hardhat and TypeChain tooling.
### Security

- ONCHAINID v3 audited by OpenZeppelin. Report: //TODO: Add Link.

## [2.2.2]

### Updated

- changed solidity version from fixed to flexible (adding ^ before version) to allow using other compilation settings on contracts importing the interfaces

## [2.2.1]

### Changed

- Replaced the storage slot used for ImplementationAuthority on the proxies, to avoid conflict with ERC-1822 on
  block explorers. By using the same storage slot, the explorers were identifying this proxy as an ERC-1822, while
  it's a different implementation here, the storage slot is not used to store the address of the implementation but
  the address to ImplementationAuthority contract that references the implementation

## [2.2.0]

### Added

- Identities are now required to implement the standardized `function isClaimValid(IIdentity _identity, uint256
claimTopic, bytes calldata sig, bytes calldata data) external view returns (bool)`, used for self-attested claims
  (`_identity` is the address of the Identity contract).
- Implemented the `isClaimValid` function in the `Identity` contract.
- IdFactory now implements the `implementationAuthority()` getter.

## [2.1.0]

### Added

- Implemented a new contract `Gateway` to interact with the `IdFactory`. The `Gateway` contract allows individual
  accounts (being EOA or contracts) to deploy identities for their own address as a salt. To deploy using
  a custom salt, a signature from an approved signer is required.
- Implemented a new base contract `Verifier` to be extended by contract requiring identity verification based on claims
  and trusted issuers.

## [2.0.1]

### Added

- added method createIdentityWithManagementKeys() that allows the factory to issue identities with multiple
  management keys.
- tests for the createIdentityWithManagementKeys() method

## [2.0.0]

Version 2.0.0 Audited by Hacken, more details [here](https://tokeny.com/wp-content/uploads/2023/04/Tokeny_ONCHAINID_SC-Audit_Report.pdf)

### Breaking changes

## Deprecation Notice

- ClaimIssuer `revokeClaim` is now deprecated, usage of `revokeClaimBySignature(bytes signature)` is preferred.

### Added

- Add typechain-types (targeting ethers v5).
- Add tests cases for `execute` and `approve` methods.
- Add method `revokeClaimBySignature(bytes signature)` in ClaimIssuer, prefer using this method instead of the now
  deprecated `revokeClaim` method.
- Add checks on ClaimIssuer to prevent revoking an already revoked claim.
- Added Factory for ONCHAINIDs

### Updated

- Switch development tooling to hardhat.
- Implemented tests for hardhat (using fixture for faster testing time).
- Prevent calling `approve` method with a non-request execute nonce (added a require on `executionNone`).
- Update NatSpec of `execute` and `approve` methods.

## [1.4.0] - 2021-01-26

### Updated

- Remove constructor's visibility

## [1.3.0] - 2021-01-21

### Added

- Ownable 0.8.0
- Context 0.8.0

### Updated

- Update version to 1.3.0
- Update contracts to SOL =0.8.0
- Update test to work with truffle
- Update truffle-config.js
- Update solhint config

## [1.2.0] - 2020-11-27

### Added

- Custom Upgradable Proxy contract that behaves similarly to the [EIP-1822](https://eips.ethereum.org/EIPS/eip-1822): Universal Upgradeable Proxy Standard (UUPS), except that it points to an Authority contract which in itself points to an implementation (which can be updated).
- New ImplementationAuthority contract that acts as an authority for proxy contracts
- Library Lock contract to ensure no one can manipulate the Logic Contract once it is deployed
- Version contract that gives the versioning information of the implementation contract

### Moved

- variables in a separate contract (Storage.sol)
- structs in a separate contract (Structs.sol)

### Updated

- Update contracts to SOL =0.6.9

## [1.1.2] - 2020-09-30

### Fixed

- Add Constructor on ClaimIssuer Contract

## [1.1.1] - 2020-09-22

### Fixed

- Fix CI

## [1.1.0] - 2020-09-16

### Added

- ONCHAINID contract uses Proxy based on [EIP-1167](https://eips.ethereum.org/EIPS/eip-1167).
- New contracts,CloneFactory and IdentityFactory
- Github workflows actions
- Build script
- Lint rules for both Solidity and JS
- Ganache-Cli
- Rules for eslint (eslintrc)
- Rules for solhint
- new Tests for Proxy behavior

### Changed

- Replaced Constructor by "Set" function on ERC734
- "Set" function is callable only once on ERC734
- Replaced Yarn by Npm
- Replaced coverage script by coverage plugin
- old Tests for compatibility with new proxy
