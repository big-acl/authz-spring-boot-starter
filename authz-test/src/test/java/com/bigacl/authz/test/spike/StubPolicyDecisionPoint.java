package com.bigacl.authz.test.spike;

import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.AuthzResponse;
import com.bigacl.authz.core.pdp.PolicyDecisionPoint;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * Integration check only: a trivial PDP with one switchable decision.
 */
public class StubPolicyDecisionPoint implements PolicyDecisionPoint {

    final List<AuthzRequest> requests = new CopyOnWriteArrayList<>();

    volatile boolean decision = true;

    @Override
    public AuthzResponse evaluate(AuthzRequest request) {
        requests.add(request);
        return new AuthzResponse(decision);
    }

    @Override
    public String getType() {
        return "stub";
    }
}
