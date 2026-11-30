# SPDX-License-Identifier: EUPL-1.2
"""The lobby (decision 0036): one public entry several homes share. The lobby is the Go service `cmd/keyclerk-lobby`;
this package is the home's side of it (sign the manifest, pull, open, acknowledge, publish statuses), using only the
signed-object helpers (keyclerk.edge) and the envelope to a key (keyclerk.relay)."""
from keyclerk.lobby.home import LobbyHome, LobbyRefusal, PullResult, Request, enc_public  # noqa: F401
