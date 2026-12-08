// SPDX-FileCopyrightText: Copyright 2026 Carabiner Systems, Inc
// SPDX-License-Identifier: Apache-2.0

package options

// The groups the flags of the options sets belong to. A program that
// installs the tiered help of the command package
// (command.InstallTieredHelp) shows the common flags only; the note
// about the flags it left out names these groups, and --help-all=<group>
// shows those of one.
//
// The groups do not follow the flag prefix a set is built with: a set
// with bare flag names keeps its group.
const (
	groupSigning  = "signing"
	groupKeys     = "keys"
	groupSigstore = "sigstore"
	groupSpiffe   = "spiffe"
	groupPKI      = "pki"
)
