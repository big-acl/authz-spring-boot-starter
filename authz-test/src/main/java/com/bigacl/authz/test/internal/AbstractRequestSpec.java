package com.bigacl.authz.test.internal;

import com.bigacl.authz.test.RequestSpec;

/**
 * The criteria part shared by rule declarations and verifications.
 */
abstract class AbstractRequestSpec<SELF extends RequestSpec<SELF>> implements RequestSpec<SELF> {

    private RequestCriteria criteria = RequestCriteria.any();

    abstract SELF self();

    RequestCriteria criteria() {
        return criteria;
    }

    @Override
    public SELF subject(String id) {
        criteria = criteria.subject(id);
        return self();
    }

    @Override
    public SELF subject(String type, String id) {
        criteria = criteria.subject(type, id);
        return self();
    }

    @Override
    public SELF action(String name) {
        criteria = criteria.action(name);
        return self();
    }

    @Override
    public SELF resource(String type) {
        criteria = criteria.resource(type);
        return self();
    }

    @Override
    public SELF resource(String type, String id) {
        criteria = criteria.resource(type, id);
        return self();
    }

    @Override
    public SELF resourceWithoutId(String type) {
        criteria = criteria.resourceWithoutId(type);
        return self();
    }
}
