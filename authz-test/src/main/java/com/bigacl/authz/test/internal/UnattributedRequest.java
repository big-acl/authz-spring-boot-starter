package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.AuthzRequest;

/**
 * A request received on a thread that belongs to no test while several tests were running.
 *
 * @param request    the request, which was denied
 * @param threadName the thread on which it was evaluated
 */
public record UnattributedRequest(AuthzRequest request, String threadName) {
}
