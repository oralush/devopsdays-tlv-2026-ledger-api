package lab.gate

import rego.v1

# --- helpers ---

good_build_identity := {
	"kind": "build-identity",
	"verified": true,
	"signer": "test",
	"predicate": {"signatureVerified": true, "tree": "abc123"},
}

good_unit_test := {
	"kind": "unit-test",
	"verified": true,
	"signer": "test",
	"predicate": {"failed": 0, "passed": 10},
}

good_security_scan := {
	"kind": "security-scan",
	"verified": true,
	"signer": "test",
	"predicate": {"critical": 0, "high": 2},
}

# --- rule 1: no build-identity ---

test_deny_no_build_identity if {
	deny["no verified build-identity evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_unit_test],
	}
}

test_allow_with_build_identity if {
	allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# --- rule 2: signature not verified ---

test_deny_signature_not_verified if {
	deny["build-identity signature not verified"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test",
			"predicate": {"signatureVerified": false, "tree": "abc123"},
		}, good_unit_test],
	}
}

# --- rule 3: wrong tree ---

test_deny_wrong_tree if {
	deny["build-identity belongs to different content"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [{
			"kind": "build-identity",
			"verified": true,
			"signer": "test",
			"predicate": {"signatureVerified": true, "tree": "different"},
		}, good_unit_test],
	}
}

# --- rule 4: no unit-test ---

test_deny_no_unit_test if {
	deny["no verified unit-test evidence"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity],
	}
}

test_deny_failed_unit_tests if {
	deny["unit-test has failed tests"] with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, {
			"kind": "unit-test",
			"verified": true,
			"signer": "test",
			"predicate": {"failed": 1, "passed": 9},
		}],
	}
}

# --- rule 5: STAGING requires security-scan ---

test_deny_staging_no_scan if {
	deny["no verified security-scan evidence"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

test_deny_staging_critical_findings if {
	deny["security-scan has critical findings"] with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, {
			"kind": "security-scan",
			"verified": true,
			"signer": "test",
			"predicate": {"critical": 1, "high": 0},
		}],
	}
}

test_allow_staging_with_scan if {
	allow with input as {
		"stage": "STAGING",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}

# scan rule does not apply to DEV
test_allow_dev_without_scan if {
	allow with input as {
		"stage": "DEV",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test],
	}
}

# --- PROD: release-approval rules ---

good_release_approval := {
	"kind": "release-approval",
	"verified": true,
	"signer": "test",
	"predicate": {"approver": "Rita Release-Manager", "role": "Release Manager", "ticket": "CHG0012345"},
}

test_deny_prod_no_approval if {
	deny["no verified release-approval evidence"] with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan],
	}
}

test_deny_prod_wrong_role if {
	d := deny with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, {
			"kind": "release-approval",
			"verified": true,
			"signer": "test",
			"predicate": {"approver": "Dev Dan", "role": "Developer", "ticket": "CHG0099"},
		}],
	}
	some msg in d
	startswith(msg, "no release-approval by a Release Manager")
}

test_allow_prod_with_release_manager if {
	allow with input as {
		"stage": "PROD",
		"expected_tree": "abc123",
		"evidence": [good_build_identity, good_unit_test, good_security_scan, good_release_approval],
	}
}
