# 0044. A quickstart that gates each release

- Status: accepted (2026-12-03), the maintainer's answers of the same day. For 0.32.x, item 1 of the roadmap.
- Builds on 0026 and 0027 (signed, reproducible release images), 0042 and 0043 (the flows the walk exercises), and
  the maintainer's positioning of 2026-12-03: governance for Keycloak, able to serve beside another identity provider.

## Context
A live walk on 2026-12-03 found that the whole invitation and renewal flow had never worked over HTTP although every
unit test passed, and that the web app's wording had drifted from the desk's. Units judge the engine; nothing judged
the product as someone runs it. Nobody but the maintainer can try KeyClerk today: the install guide is 588 lines and
the only walk is a developer tool built on a deployment's own realm script.

## Decision
1. **One compose stack, `quickstart/`.** Keycloak, the checking signer, the desk and the lobby, each from a published
   image pinned by digest, plus a one-shot setup job. `docker compose up` or `podman-compose up` brings it up on one
   host in minutes, on loopback only, with generated secrets kept in a volume, never in the repository.
2. **KeyClerk's own realm setup.** The setup job configures a home realm and one partner organisation through
   Keycloak's admin API: the desk client, the writer and reader clients, the identity provider with the
   `identity_provider` session-note mapper, and a second factor after the organisation's sign-in. It depends on no
   deployment's tooling.
3. **A lobby image.** The lobby is released as `ghcr.io/keyclerk/keyclerk-lobby`, built, signed and checked for
   reproducibility like the engine's images, so the stack runs only what ships.
4. **A scripted walk, the release gate.** A headless browser walks the stack: a lobby request, the sponsor's
   invitation, the manager's approval, the person's acceptance through the organisation's sign-in, a renewal, a
   backup and its restore, and an upgrade from the previous release's images. It runs in GitHub Actions on every
   release pull request against the images that pull request builds; a red walk blocks the merge. One command runs
   it locally.
5. **What it is not.** Not a production deployment: no TLS, test passwords, a single host. The install guide stays
   the reference for deployments; the quickstart links to it.

## Considered
- A Python launcher instead of compose: nothing to install, but not the form people expect; compose also runs as is
  in CI.
- Building the lobby in the stack from source: no release change, but the walk would test code that is not exactly
  what ships.
- Running the walk only locally: cheaper, but a gate that depends on remembering to run it is not a gate.
