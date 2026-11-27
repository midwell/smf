// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package lawfulintercept

import (
	"testing"
	"time"

	"github.com/omec-project/util/li/types"
)

// An activation and its replay that both go unanswered may still be applied by the POI, which
// applies a request it has read whether or not the requester gave up. So the withdrawal that
// follows does not end at a 2020: the POI is asked again until it acknowledges.
func TestAWithdrawalAfterAnUnansweredActivationOutlivesA2020(t *testing.T) {
	poi := newFakePOI(t)
	s := triggerSubsystem(t, poi)

	poi.mu.Lock()
	poi.activateScript = []string{scriptUnbindable, scriptUnbindable}
	poi.refuseOn, poi.refuseCode = deactivateTaskRequest, x1CodeNoSuchTask
	poi.mu.Unlock()
	// The POI applies the request it never answered, after it answered the first withdrawal.
	s.triggers.sleep = func(time.Duration) {
		poi.mu.Lock()
		poi.refuseOn = ""
		poi.mu.Unlock()
	}

	warrant := types.InterceptTask{XID: testXIDPrimary, Products: []types.ProductType{types.ProductCC}}
	upfs := []upfSession{{node: upfNode(trigNodeA), addr: trigNodeA, seid: 0x2632898145f4d191}}
	s.installFor("session-ref-1", []types.InterceptTask{warrant}, upfs, 7)

	awaitMessages(t, poi, deactivateTaskRequest, 2)
	awaitPending(t, s.triggers, 0)
}

// The window is bounded: once it has passed, a 2020 says the POI does not hold the trigger.
func TestAnUnansweredActivationStaysOpenForItsWindowOnly(t *testing.T) {
	s := triggerSubsystem(t, newFakePOI(t))
	now := time.Unix(1_700_000_000, 0)
	s.triggers.now = func() time.Time { return now }

	const xid = types.XID(testXIDHeld)
	s.triggers.activationUnanswered(xid)

	now = now.Add(unansweredActivationWindow - time.Second)
	if !s.triggers.activationOpen(xid) {
		t.Error("the activation is closed inside its window")
	}
	now = now.Add(2 * time.Second)
	if s.triggers.activationOpen(xid) {
		t.Error("the activation is still open after its window")
	}
}
