# What an edge's ceiling allows (decision 0014 point 4). The officer signs the ceiling as data; this policy, shipped and
# signed with KeyClerk, reads it, in the core when a bundle is cut and in the edge agent from the same module. Core
# policy narrows; the ceiling is never widened by it.
#
# input: {"ceiling": {persons, roles, targets, classes, max_lease_hours, max_offline_hours, profile, ...},
#         "entry": {"kind": "lease" | "visit" | "unlock", "person", "roles": [...], "targets": [...], "class", "hours",
#                   "minutes", "attested_profile": "assured" | "basic" | null}}
# A ceiling's optional "unlock" (edge protocol 1.7): {persons, roles, targets, max_minutes, basic}; without it the edge
# allows no phoned unlock. An unlock entry's roles: at the desk, the person's live leases' roles for the target; on
# the node, the roles of their leases for the target in the bundle it last verified, any window, never revoked.
package keyclerk.ceiling

import rego.v1

person_inside if input.entry.person in input.ceiling.persons

# a role (a group of the core) admits only to low-class leases: core administrators control group membership, so for
# elevated and privileged leases and for visits the officer names the persons
person_inside if {
	input.entry.kind == "lease"
	input.entry.class == "low"
	some r in object.get(input.entry, "roles", [])
	r in input.ceiling.roles
}

# a phoned unlock: the persons or roles the officer named for it
person_inside if {
	input.entry.kind == "unlock"
	unlock_person
}

refusals contains "the person is outside the edge's ceiling" if not person_inside

refusals contains "a target outside the edge's ceiling" if {
	some t in input.entry.targets
	not t in input.ceiling.targets
}

refusals contains "a lease class the ceiling does not allow" if {
	input.entry.kind == "lease"
	not input.entry.class in input.ceiling.classes
}

refusals contains "longer than the ceiling's longest lease" if {
	input.entry.kind == "lease"
	input.entry.hours > input.ceiling.max_lease_hours
}

refusals contains "a visit window longer than the ceiling's longest offline validity" if {
	input.entry.kind == "visit"
	input.entry.hours > input.ceiling.max_offline_hours
}

refusals contains "visit leases need an assured edge, by its ceiling and its attestation" if {
	input.entry.kind == "visit"
	input.ceiling.profile != "assured"
}

refusals contains "visit leases need an assured edge, by its ceiling and its attestation" if {
	input.entry.kind == "visit"
	object.get(input.entry, "attested_profile", null) != "assured"
}

# --- phoned unlock (edge protocol 1.7): denied unless the officer's ceiling allows it, for whom and what it names ---

unlock_rules := object.get(input.ceiling, "unlock", null)

unlock_person if input.entry.person in object.get(unlock_rules, "persons", [])

unlock_person if {
	some r in object.get(input.entry, "roles", [])
	r in object.get(unlock_rules, "roles", [])
}

refusals contains "the edge's ceiling allows no phoned unlock" if {
	input.entry.kind == "unlock"
	unlock_rules == null
}

refusals contains "the person is outside the ceiling's phoned-unlock rules" if {
	input.entry.kind == "unlock"
	unlock_rules != null
	not unlock_person
}

refusals contains "a target outside the ceiling's phoned-unlock rules" if {
	input.entry.kind == "unlock"
	unlock_rules != null
	some t in input.entry.targets
	not t in object.get(unlock_rules, "targets", [])
}

refusals contains "longer than the ceiling's longest phoned unlock" if {
	input.entry.kind == "unlock"
	unlock_rules != null
	not within_minutes
}

# written positively (0.30 review A9): a missing or non-numeric minutes or max_minutes refuses, never passes
within_minutes if {
	is_number(input.entry.minutes)
	is_number(unlock_rules.max_minutes)
	input.entry.minutes >= 1
	input.entry.minutes <= unlock_rules.max_minutes
}

refusals contains "a phoned unlock names at least one target" if {
	input.entry.kind == "unlock"
	count(object.get(input.entry, "targets", [])) == 0
}

refusals contains "a phoned unlock on a basic edge needs the ceiling's consent" if {
	input.entry.kind == "unlock"
	unlock_rules != null
	not assured_unlock
	object.get(unlock_rules, "basic", false) != true
}

assured_unlock if {
	input.ceiling.profile == "assured"
	object.get(input.entry, "attested_profile", null) == "assured"
}

decision := {"allow": count(refusals) == 0, "refusals": refusals}
