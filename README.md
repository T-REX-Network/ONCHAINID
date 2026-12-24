## ![ONCHAINID Smart Contracts](./onchainid_logo_final.png)

![GitHub](https://img.shields.io/github/license/T-REX-Network/ONCHAINID?color=green)
![GitHub release (latest by date)](https://img.shields.io/github/v/release/T-REX-Network/ONCHAINID)
![GitHub Workflow Status (branch)](https://img.shields.io/github/actions/workflow/status/T-REX-Network/ONCHAINID/foundry.yml?branch=main)
![GitHub repo size](https://img.shields.io/github/repo-size/T-REX-Network/ONCHAINID)
![GitHub Release Date](https://img.shields.io/github/release-date/T-REX-Network/ONCHAINID)

---

# ONCHAINID Smart Contracts

Digital identities for the T-REX ecosystem. ONCHAINID implements the ERC-734 (key holder) and ERC-735 (claim holder) standards, rebuilt on top of a modular ERC-7579 account with ERC-4337 support.

ONCHAINID v3 was designed and built by [T-REX Network](https://www.t-rex.network) in collaboration with [OpenZeppelin](https://www.openzeppelin.com).

Learn more about ONCHAINID and the T-REX Network on the official website: [https://www.t-rex.network](https://www.t-rex.network).

## What is an ONCHAINID identity?

An identity is a smart contract that belongs to a person, a company, an asset, or any other subject. It does two things:

- **Holds keys (ERC-734).** Keys are addresses granted specific purposes, such as managing the identity or signing claims.
- **Holds claims (ERC-735).** Claims are signed statements about the identity, for example "this identity passed KYC", issued by trusted parties.

Each identity is a modular account. Extra behaviour — claims, execution rules, signature checks, social recovery — is added through installable modules, so the core stays small and each feature can be reviewed on its own.

## Architecture

The identity is built in layers. Each layer has one job:

- **`Identity`** — the concrete contract that gets deployed. It wires the pieces below together and runs a single, one-shot setup step when the proxy is created.
- **`SmartAccount`** — the ERC-7579 modular account. It gates module install and removal on the key registry's `MANAGEMENT` purpose and purpose-checks calls coming from installed executors; user operations are authorized by the installed validator, which the account trusts to scope its own signers.
- **`KeyManager`** — the ERC-734 key registry. It is the single source of truth for which key holds which purpose. Every other part of the system reads keys from here.

Claims (ERC-735) are **not** built into `Identity`. They are served by an installed module (`ERC734Validator`) and reached through the account's fallback handler. If no module is installed to answer them, calling a claim function reverts.

### Key purposes

Each key can hold one or more purposes:

| Purpose         | Value | What it can do                                              |
| --------------- | ----- | ---------------------------------------------------------- |
| `MANAGEMENT`    | 1     | Manage the identity: keys, modules, and top-level settings |
| `ACTION`        | 2     | Execute approved actions on behalf of the identity         |
| `CLAIM_SIGNER`  | 3     | Sign claims for the identity                               |
| `ENCRYPTION`    | 4     | Hold encryption material                                   |
| `CLAIM_ADDER`   | 5     | Add claims to the identity                                 |
| `PROPOSER`      | 6     | Queue an execution, but not run or approve it on its own   |

### Identity types

The factory tags every identity with a type: `ASSET` (1), `INDIVIDUAL` (2), `CORPORATE` (3), `IOT` (4), `CLAIM_ISSUER` (5), `SMART_CONTRACT` (6), `PUBLIC_AUTHORITY` (7), `AI_AGENT` (8).

## Modules

Modules follow the ERC-7579 standard and are installed per identity:

- **`ERC734Validator`** — validates user-operation signatures against the key registry, and serves the ERC-735 claim calls reached through the account fallback.
- **`ERC7579Validator`** — signature validator used to verify user operations.
- **`KeyApprovalModule`** — an executor that owns the execution queue, auto-approval rules, and execution nonce. Queueing requires the `PROPOSER` purpose.
- **`RecoveryModule`** — social recovery for an identity (see notes below).
- **`EASClaimIssuer`** — a stateless claim issuer that reads [EAS](https://attest.org) attestations live (see notes below).

**A module can refuse to be uninstalled.** If a module's `onUninstall` reverts, the uninstall reverts, and the DELEGATECALL OpenZeppelin documents as the way out is refused by the account. An executor can still be disarmed by removing its MODULE key, but a validator or a fallback handler stays installed, and a validator keeps validating user operations. Only install modules you trust to let themselves be removed. The modules in this repository never revert in `onUninstall`.

## Sending user operations (ERC-4337)

Identities can be driven through an ERC-4337 EntryPoint, but bundlers that enforce the [ERC-7562](https://eips.ethereum.org/EIPS/eip-7562) validation rules (public-mempool bundlers do) reject the user operations of an **unstaked** identity. Identities are unstaked by default. Validating a user operation breaks two of ERC-7562's storage rules for unstaked accounts:

- The shared `ERC734Validator` keeps every account's keys in one nested mapping. The slots it reads during validation are derived from the key hash, so ERC-7562 does not count them as belonging to the account.
- Each identity is a `BeaconProxy`, which reads its implementation from the shared beacon's storage on every call, `validateUserOp` included.
- For a user operation signed below MANAGEMENT, `ERC734Validator` asks the factory whether each call target is a gateway (see Cross-chain links), which reads factory storage that is not the account's. An admin change to the gateway lists can also invalidate pending user operations at once.
- `ERC734Validator` and `IdentityFactory` are ERC-1967 proxies, so every call to them during validation also reads the proxy's implementation slot, and `ERC734Validator` reads the factory's address from its own storage. Neither is the account's storage.

None of these can be removed without giving up the shared registry and the shared upgrade path, so the supported setups are:

- **Stake the identity with the EntryPoint.** The reference bundler (eth-infinitism) lets a staked account read the storage of other contracts during validation, so it accepts its user operations. ERC-7562 as written grants this only to a staked paymaster or factory, so check what your bundler does. To stake, the identity itself calls `EntryPoint.addStake(unstakeDelaySec)` with the stake as value. The amount and the delay must meet the bundler's `MIN_STAKE_VALUE` and `MIN_UNSTAKE_DELAY`. An unstaked identity cannot send this first call as a user operation through an ERC-7562 bundler, so a MANAGEMENT key sends it directly, through the identity's ERC-734 `execute(to, value, data)` (handled by the `KeyApprovalModule`), or through a bundler that does not enforce ERC-7562. A call to the EntryPoint is management-grade: an ACTION key's request is queued and does not run until a MANAGEMENT key approves it.
- **Use a bundler that does not enforce ERC-7562**, such as a private or permissioned one.
- **Skip the EntryPoint.** A key holder can call the identity directly, for example through the `KeyApprovalModule`.

**Passkey (WebAuthn) keys need the P-256 precompile.** They verify through OpenZeppelin's `P256`, which calls the P-256 precompile at `0x100` (RIP-7212 on rollups, EIP-7951 on L1; ERC-7562 allows it). On a chain without it, `P256` falls back to a much more expensive Solidity check, and the call to an address without code also breaks ERC-7562. Check that every chain you deploy to has the precompile (Base does) before you rely on passkeys for user operations.

## Factory and cross-chain addresses

`IdentityFactory` deploys each identity as a beacon proxy using `CREATE3`. Because of `CREATE3`, a given `(salt, wallet)` resolves to the **same identity address on every chain** — as long as the factory itself sits at the same address on each chain.

This relies on the standard EVM `CREATE2` derivation `keccak256(0xff, sender, salt, keccak256(initCode))`. Chains that deviate from this derivation produce different addresses. The most common case is **zkSync Era** (and other non-EVM-equivalent zkEVMs), which uses a different prefix byte and hashes bytecode and constructor inputs differently. Since `CREATE3` is built on `CREATE2`, this difference cascades: identities on zkSync will not match addresses on standard EVM chains, no matter which `CREATE3` implementation is used.

**Supported chains:** the stack targets chains that follow the canonical `CREATE2` derivation. The factory enforces this at setup: `initializeBeacon` compares the address `CREATE3` actually deployed the beacon to against the address the factory computes from its own address, and reverts with `BeaconAddressMismatch` if they differ. On a divergent chain (zkSync Era and similar) initialization therefore fails atomically instead of leaving a factory whose beacon lives at an address it can never reach.

**Keeping the factory address on a new chain.** The factory is an ERC-1967 proxy, and its constructor takes the implementation address and the `initialize` call, which contains the authority address. With `CREATE2`, the proxy's address depends on both. To get the same factory address on a new chain, use the same `CREATE2` deployer, salt and proxy bytecode, and pass the implementation and authority addresses used in the first deployment, even if the factory was upgraded since. Both contracts must exist at those addresses on the new chain. Upgrade the factory to the current implementation afterwards.

The factory offers two entry points:

- **`createIdentity`** — the caller deploys an identity for themselves and is linked as the first wallet.
- **`createIdentityFor`** — the caller deploys an identity for another account (a token, a vault, and so on). This requires the right role for that identity type.

Each identity type must be registered by an admin before it can be used, and access is controlled with OpenZeppelin's `AccessManager`.

**Cross-chain links.** A wallet on another chain links to an identity by sending a proposal through an ERC-7786 gateway the factory trusts; the named identity then accepts it. An ACTION key cannot link its identity's address to a different identity: the factory refuses such a link when it knows the identity, and an identity created on another chain only, which has no record here, is stopped on its own chain, where a call from the identity to a gateway needs MANAGEMENT because the message proposes links in its name. A MANAGEMENT key can still send such a proposal, and nothing undoes the link if that identity is later deployed here. A gateway counts when its factory trusts it for receiving (`setTrustedGateway`) or lists it for sending (`setOutboundGateway`). So list every gateway identities send through with `setOutboundGateway` on every chain where identities live, including a send-only chain, and remove one only once no factory on another chain trusts it any more. List a forwarder or router that sends in the identity's name too, and never trust a gateway that authenticates the sender by ERC-1271 signature.

### Upgrading identities

All identities share one implementation through the factory's beacon, and `upgradeBeacon` swaps it for every identity at once. The key registry (`ERC734Validator`) is a separate proxy, upgraded on its own (see below): an implementation must keep the registry the identities already hold their keys in, and that registry must have every function the implementation calls on it. The factory checks this before an upgrade. The implementation reports the `IKeyRegistry` interface id it was built with (`requiredRegistryInterface`), and the registry must answer it through ERC-165.

**Deployments made before this check must not be upgraded to the current implementation.** Their registry has older `addKey` / `removeKey` signatures, so every key write would revert, and their factory does not have the check that would refuse the upgrade. Use a new deployment of the full stack instead.

The same holds for a factory without `isGateway`. The implementation asks the factory whether a target is a gateway on every executor call below MANAGEMENT, so on such a factory those calls would revert. Upgrading the factory proxy does not help a deployment made before it was upgradeable, which has no proxy to upgrade. Deploy the full stack again rather than upgrading such a beacon.

### Upgrading the factory, the key registry and the reputation registry

`IdentityFactory`, `ERC734Validator` and `ReputationRegistry` are each deployed behind an ERC-1967 proxy and upgraded through UUPS (`upgradeToAndCall`), gated by the AccessManager. Their state lives in ERC-7201 namespaces, so an upgrade keeps it. Identity and beacon addresses derive from the factory's proxy address, and the factory's EIP-712 domain names the proxy, so an upgrade moves no identity and invalidates no wallet link signature. Each proxy runs `initialize` from its constructor: `initialize` refuses to run once the proxy has code, so a proxy deployed without init data stays uninitialized for good instead of going to the first caller. The implementations lock their own initializers. The validator refuses a new implementation that does not support `IKeyRegistry`, the interface live identities call on it.

**Changing `IKeyRegistry` takes three steps, in this order.** The validator checks the interface id compiled into its running implementation, not the one the current identity implementation needs. So once a validator that supports both the old and the new interface is live, nothing stops the next one from dropping the old functions, and every call to them from the identities or the factory would revert.

1. Upgrade the validator to an implementation that supports both the old and the new interface.
2. Upgrade the identities with `upgradeBeacon` and the factory with `upgradeToAndCall`, both to the new interface. The factory calls the registry too, each time it creates an identity.
3. Only then, upgrade the validator to an implementation without the old functions.

**The upgrade role holds every identity.** Whoever can upgrade the validator can rewrite every identity's keys and claims, whoever can upgrade the factory can rewrite every wallet link, and whoever can call `upgradeBeacon` on the factory can replace the code of every identity. Restrict `upgradeToAndCall` on the three proxies and `upgradeBeacon` on the factory to a dedicated `UPGRADER` role with `setTargetFunctionRole`, and grant it with an execution delay, so an upgrade is scheduled in the AccessManager and can be seen and cancelled before it runs. The delay only holds if the admin cannot skip it: give `UPGRADER` a grant delay (`setGrantDelay`), otherwise the admin can grant itself the role with no execution delay, and give each of the three proxies a target admin delay (`setTargetAdminDelay`), otherwise the admin can map these functions back to its own role or move the proxy to another authority at once. The AccessManager applies both of these delays only 5 days after they are set, so set them at least that long before you rely on them. A function with no role set falls to the AccessManager's admin role, which has no delay by default.

## ERC-1271 signatures

An identity answers ERC-1271 `isValidSignature` with plain ERC-1271: the signature is `validator (20 bytes) || abi.encode(signer, signature)`, and the key signs the app's hash as is. Only a key with ACTION (or MANAGEMENT) can sign; MODULE keys never can.

- **A key shared with another account signs for both.** If a wallet is also a key on its identity, a signature it makes for one is valid for the other when the signed message does not name the owner (Permit2 signature transfers are the usual example).
- **Identities are not meant to hold assets.** An identity holds keys and claims. Keep tokens and approvals in the wallets, not on the identity, and do not give an identity Permit2 approvals.
- **An identity that co-owns a multisig is not covered by "no assets".** When an identity is an owner of a Safe or another multisig account, its signature is a vote. A key shared with another owner, such as the key's own wallet or a second identity, makes one signature count for both, so one person can reach the threshold alone. Keep each signing key on one owner only, and check the owner set before deploying the account and before adding a key.
- **Why not ERC-7739.** ERC-7739 would bind each signature to the identity, but it does not compose: a key that is itself a smart wallet using ERC-7739 could not produce a readable signature for the identity. Plain ERC-1271 works with every app.

## Post-quantum claim signing keys

A claim signature can take up to 8,192 bytes, and the signer data of a key up to 1,024 bytes. What to register as the key depends on the size of the scheme's public key.

**Hash-based schemes (SPHINCS-, SLH-DSA): register the public key itself.** It takes 32 to 64 bytes, so the signer data is `verifier (20 bytes) || publicKey`, where the verifier is an ERC-7913 contract. SPHINCS- signatures (3,704 to 6,512 bytes) fit under the limit. Among the standard SLH-DSA parameter sets, only the 128s ones do (7,856 bytes): the others start at 16,224 bytes.

**ML-DSA: register a short signer.** Every ML-DSA signature fits under the limit, but the public key takes 1,312 to 2,592 bytes and cannot be registered itself. Use one of these instead:

- **A verifier and a commitment to the public key.** The signer data is `verifier (20 bytes) || keccak256(publicKey) (32 bytes)`, 52 bytes in total. The verifier is an ERC-7913 contract that knows the public key behind the commitment, for example because it is stored on-chain or sent inside the signature. A public key sent inside the signature counts toward the 8,192 bytes.
- **An ERC-1271 contract.** The signer data is the 20-byte address of a contract that holds the public key and checks the signature in `isValidSignature`.

This repository does not ship a post-quantum verifier.

## Replacing and revoking claims

A signed claim stays valid until it expires or its issuer revokes it. A holder keeps one claim per issuer and topic.

- **A replaced claim is revoked.** When a new claim from the same issuer and topic is added, through the issuer's `addClaimTo` or by the holder, the claim it replaces is revoked on the issuer's set, so it cannot be put back. Removing a claim revokes it the same way.
- **`addClaimTo` does not depend on the holder.** It also revokes, on the issuer's own set, the claim that issuer last pushed to the same subject and topic, so a holder that swaps its `addClaim` handler for one that stores nothing still loses the old claim. A claim the holder added itself through such a handler is not seen by the issuer; revoke it explicitly.
- **Adding a claim can revoke the current one.** Anyone who can add a claim on the holder, including a CLAIM_ADDER key that cannot remove claims, can revoke the holder's current claim by writing an older, still-valid one from the same issuer over it. The issuer then has to sign a new one.
- **Do not revoke the old claim after adding the new one.** It is already revoked, so `revokeClaim` reverts with `ClaimAlreadyRevoked`, which fails a batch that does both. Revoke first, or let the replacement revoke it.

## Rotating a claim signing key

`removeKey` stops a claim signing key and also invalidates every claim it signed, because a claim is valid only while its signer holds CLAIM_SIGNER. To retire a key and keep its claims, the issuer calls `revokeSigningKey(keyHash, revokedAt)` instead. It needs a MANAGEMENT key on the issuer.

- **Rotation.** Add the new key as CLAIM_SIGNER and sign with it, then call `revokeSigningKey(oldKeyHash, revokedAt)` with the time the old key stopped signing. The old key loses CLAIM_SIGNER. Its claims dated strictly before `revokedAt` stay valid, whether stored on an identity or held off-chain, and nothing is signed again. A claim dated at `revokedAt` or later reads `NotIssued`.
- **A claim's date is written by its signer.** Whoever holds a rotated key can sign a new claim dated before `revokedAt`, and it passes. Rotation is for a key the issuer still controls.
- **Leaked key.** Call `revokeSigningKey(keyHash, 0)`. No claim of that key stays valid, the same outcome as `removeKey`, so the issuer signs the genuine ones again with another key. A key already rotated moves to 0 with a second call.
- **`revokedAt` cannot be in the future**, and it is in seconds. A later call on a rotated key changes the date, earlier or later.
- **Adding the key back as CLAIM_SIGNER or MANAGEMENT ends the revocation.** The key signs again, and a later `removeKey` drops all its claims.
- **A MANAGEMENT key cannot be revoked directly**, since MANAGEMENT counts as CLAIM_SIGNER. Add CLAIM_SIGNER to it, remove MANAGEMENT, then revoke.
- **Expiry and `revokeClaim` still apply** to the claims a rotated key keeps.
- **The selector must be routed.** `revokeSigningKey` is served by `ERC734Validator` through the issuer's fallback, so the module bundle of each identity type that issues claims lists `IClaimIssuer.revokeSigningKey.selector`. An issuer created before that installs it once, from a MANAGEMENT key: `installModule(MODULE_TYPE_FALLBACK, <ERC734Validator proxy>, abi.encodePacked(IClaimIssuer.revokeSigningKey.selector))`. Until then the call reverts with `ERC7579MissingFallbackHandler` and nothing else changes for that issuer.

## Recovery module integration notes

`RecoveryModule` adds social recovery to an identity. It is a thin wrapper around OpenZeppelin's `ERC7579SocialRecoveryExecutor`, pulled in from the `openzeppelin-accounts` repository via soldeer, pinned to the commit that closes OpenZeppelin's September 2026 audit of that module. All recovery logic lives upstream; the wrapper only turns the upstream `abstract` contract into a deployable one.

- **Guardians recover the identity, not a password.** A set of guardians can, together, restore access by meeting a threshold. Recovery is weighted and quorum-based.
- **Recovery is delayed and can be cancelled.** A scheduled recovery only executes after a delay window, and it can be cancelled either by the account itself or by a guardian quorum before it runs.
- **Signatures are scoped to one identity and one module.** Each recovery request is signed against that identity's EIP-712 domain and commits to the module address, so signatures cannot be replayed against a different identity or a different module deployment.

## EAS adapter integration notes

`EASClaimIssuer` is a stateless `IClaimIssuer` that resolves claims by reading [EAS](https://attest.org) attestations live. Integrators — token issuers, compliance officers, and front-end developers — should be aware of three behaviors that are intentional design decisions, not bugs:

- **A factory-revoked wallet does not invalidate identity-level claims.** The adapter accepts an attestation whose recipient is the identity itself or any wallet *ever* linked to it, regardless of the wallet's current factory status. Rationale: if a holder revokes a compromised wallet, their identity-level KYC must not freeze with it — otherwise wallet recovery would deadlock the identity (`isVerified` would fail during the recovery itself). Audit trails will therefore legitimately show "identity KYC valid" alongside a revoked wallet link.
- **The enforcement boundary for a compromised wallet is the token-transfer layer, not the claim layer.** The revoked wallet is blocked where it acts (token transfers, factory operations); the identity's eligibility is a fact about the identity, not about any single wallet. Attestation-level kills happen on EAS (attester revokes) or on the identity (`removeClaim`).
- **`getAttestationData` is a raw read.** It returns the attestation payload even if the attestation is revoked, expired, or from an untrusted attester. Any eligibility or display decision (KYC badges, investment gating) must go through `isClaimValid` / `getClaimStatus` — decoding the payload alone can show stale data for attestations revoked on EAS.

## Getting started

This is a [Foundry](https://book.getfoundry.sh) project. Solidity `0.8.30`, EVM version `cancun`, optimizer on (200 runs). Dependencies are managed with [soldeer](https://soldeer.xyz), listed in `foundry.toml` and locked in `soldeer.lock`.

### Prerequisites

- [Foundry](https://book.getfoundry.sh/getting-started/installation) (`forge`)
- Node.js and npm (used only for git hooks and to run `forge soldeer install`)

### Install

```bash
npm ci                 # installs git hooks and runs `forge soldeer install`
# or, without the hooks:
forge soldeer install  # fetch dependencies only
```

### Build

```bash
npm run build          # forge build
```

### Test

```bash
npm test               # forge test
forge test -vvv        # with stack traces on revert (matches CI)
forge test --match-test <name>          # run a single test
forge test --match-contract <Contract>  # run all tests in one file
```

### Lint and format

```bash
npm run lint           # forge fmt --check (this is what CI runs)
npm run lint:fix       # forge fmt (auto-fix)
```

### Coverage and docs

```bash
npm run coverage       # forge coverage
npm run docs           # forge doc --serve --open
```

## Using the published package

Install the package to use the contracts and interfaces in your own project:

```bash
npm add @t-rex-network/onchainid
```

In Solidity, import the contracts or interfaces directly:

```solidity
import { IIdentity } from "@t-rex-network/onchainid/contracts/interface/IIdentity.sol";
import { IClaimIssuer } from "@t-rex-network/onchainid/contracts/interface/IClaimIssuer.sol";
```

Compiled artifacts (ABI and bytecode) are shipped in the `out/` directory of the package, one JSON file per contract, for example `out/Identity.sol/Identity.json`.

## Versioning and provenance

This repository hosts ONCHAINID **v3**, a ground-up re-architecture of the identity stack. See [CHANGELOG.md](./CHANGELOG.md) for the full release notes.

v3 originated as a fork of the ONCHAINID reference implementation by the [onchain-id project](https://github.com/onchain-id/solidity) (GPL-3.0) and has been substantially rewritten and re-architected. It is not storage-compatible or interface-compatible with the 2.x line: moving from 2.x means a new deployment, not an upgrade of existing proxies. The 2.x implementation remains available in the upstream repository.

## Security and audits

ONCHAINID v3 has been audited by OpenZeppelin. Read the [audit report](https://www.openzeppelin.com/news/onchainid-audit).

Please report security vulnerabilities responsibly to security@t-rex.network rather than opening a public issue.

## License

Copyright (C) 2026 Digital Asset Operational Services ISAC Ltd. ("T-REX Network").

This project is licensed under the GNU General Public License v3.0. See [LICENSE.md](./LICENSE.md) for the full license text and [NOTICE.md](./NOTICE.md) for copyright, provenance, and trademark information.
