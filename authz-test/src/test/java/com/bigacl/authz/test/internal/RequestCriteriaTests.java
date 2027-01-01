package com.bigacl.authz.test.internal;

import com.bigacl.authz.core.model.Action;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.model.Subject;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.assertj.core.api.Assertions.assertThatNullPointerException;

class RequestCriteriaTests {

    private static final AuthzRequest ALICE_READS_DOC_123 = request("user", "alice", "read", "Document", "123");
    private static final AuthzRequest ALICE_CREATES_DOC = request("user", "alice", "create", "Document", null);

    @Test
    void noCriteriaMatchesEverything() {
        assertThat(RequestCriteria.any().matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(RequestCriteria.any().matches(ALICE_CREATES_DOC)).isTrue();
    }

    @Test
    void subjectIdMatchesWhateverTheType() {
        RequestCriteria criteria = RequestCriteria.any().subject("alice");

        assertThat(criteria.matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(criteria.matches(request("service", "alice", "read", "Document", "123"))).isTrue();
        assertThat(criteria.matches(request("user", "bob", "read", "Document", "123"))).isFalse();
    }

    @Test
    void subjectTypeAndIdMustBothMatch() {
        RequestCriteria criteria = RequestCriteria.any().subject("user", "alice");

        assertThat(criteria.matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(criteria.matches(request("service", "alice", "read", "Document", "123"))).isFalse();
        assertThat(criteria.matches(request("user", "bob", "read", "Document", "123"))).isFalse();
    }

    @Test
    void subjectTypeMatchesWhateverTheId() {
        RequestCriteria criteria = RequestCriteria.any().subjectType("user");

        assertThat(criteria.matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(criteria.matches(request("service", "alice", "read", "Document", "123"))).isFalse();
    }

    @Test
    void actionIsCaseSensitive() {
        RequestCriteria criteria = RequestCriteria.any().action("read");

        assertThat(criteria.matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(criteria.matches(request("user", "alice", "write", "Document", "123"))).isFalse();
        assertThat(criteria.matches(request("user", "alice", "READ", "Document", "123"))).isFalse();
    }

    @Test
    void resourceTypeMatchesAnyIdIncludingNone() {
        RequestCriteria criteria = RequestCriteria.any().resource("Document");

        assertThat(criteria.matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(criteria.matches(ALICE_CREATES_DOC)).isTrue();
        assertThat(criteria.matches(request("user", "alice", "read", "Invoice", "123"))).isFalse();
    }

    @Test
    void resourceTypeAndIdMustBothMatch() {
        RequestCriteria criteria = RequestCriteria.any().resource("Document", "123");

        assertThat(criteria.matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(criteria.matches(request("user", "alice", "read", "Document", "456"))).isFalse();
        assertThat(criteria.matches(request("user", "alice", "read", "Invoice", "123"))).isFalse();
        assertThat(criteria.matches(ALICE_CREATES_DOC)).isFalse();
    }

    @Test
    void resourceWithoutIdMatchesOnlyWhenTheRequestHasNoId() {
        RequestCriteria criteria = RequestCriteria.any().resourceWithoutId("Document");

        assertThat(criteria.matches(ALICE_CREATES_DOC)).isTrue();
        assertThat(criteria.matches(ALICE_READS_DOC_123)).isFalse();
        assertThat(criteria.matches(request("user", "alice", "create", "Invoice", null))).isFalse();
    }

    @Test
    void resourceIdMatchesWhateverTheType() {
        RequestCriteria criteria = RequestCriteria.any().resourceId("123");

        assertThat(criteria.matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(criteria.matches(request("user", "alice", "read", "Invoice", "123"))).isTrue();
        assertThat(criteria.matches(ALICE_CREATES_DOC)).isFalse();
    }

    @Test
    void allGivenCriteriaMustMatch() {
        RequestCriteria criteria = RequestCriteria.any()
                .subject("alice").action("read").resource("Document", "123");

        assertThat(criteria.matches(ALICE_READS_DOC_123)).isTrue();
        assertThat(criteria.matches(request("user", "bob", "read", "Document", "123"))).isFalse();
        assertThat(criteria.matches(request("user", "alice", "write", "Document", "123"))).isFalse();
        assertThat(criteria.matches(request("user", "alice", "read", "Document", "456"))).isFalse();
    }

    @Test
    void aLaterResourceCriterionReplacesTheEarlierOne() {
        RequestCriteria criteria = RequestCriteria.any().resource("Document", "123").resource("Document");

        assertThat(criteria.matches(request("user", "alice", "read", "Document", "456"))).isTrue();
    }

    @Test
    void criteriaAreImmutable() {
        RequestCriteria base = RequestCriteria.any().action("read");

        base.resource("Invoice");

        assertThat(base.matches(ALICE_READS_DOC_123)).isTrue();
    }

    @Test
    void failedCriteriaExplainTheDifference() {
        RequestCriteria criteria = RequestCriteria.any().action("write").resource("Document", "123");

        assertThat(criteria.failedCriteria(ALICE_READS_DOC_123))
                .containsExactly("action (expected \"write\", was \"read\")");
        assertThat(RequestCriteria.any().resource("Document", "123").failedCriteria(ALICE_CREATES_DOC))
                .containsExactly("resource id (expected \"123\", was none)");
        assertThat(RequestCriteria.any().resourceWithoutId("Document").failedCriteria(ALICE_READS_DOC_123))
                .containsExactly("resource id (expected none, was \"123\")");
    }

    @Test
    void describeRendersTheCriteria() {
        assertThat(RequestCriteria.any().describe()).isEqualTo("any request");
        assertThat(RequestCriteria.any().subject("alice").describe()).isEqualTo("subject=*/alice");
        assertThat(RequestCriteria.any().subjectType("user").describe()).isEqualTo("subject=user");
        assertThat(RequestCriteria.any().resourceWithoutId("Document").describe())
                .isEqualTo("resource=Document (no id)");
        assertThat(RequestCriteria.any().subject("user", "alice").action("read").resource("Document", "123").describe())
                .isEqualTo("subject=user/alice, action=read, resource=Document/123");
    }

    @Test
    void sizeCountsTheGivenCriteria() {
        assertThat(RequestCriteria.any().size()).isZero();
        assertThat(RequestCriteria.any().action("read").resource("Document").size()).isEqualTo(2);
        assertThat(RequestCriteria.any().subject("user", "alice").resource("Document", "123").size()).isEqualTo(4);
        assertThat(RequestCriteria.any().resourceWithoutId("Document").size()).isEqualTo(2);
    }

    @Test
    void nullValuesAreRejected() {
        assertThatNullPointerException().isThrownBy(() -> RequestCriteria.any().action(null))
                .withMessage("action name must not be null");
        assertThatNullPointerException().isThrownBy(() -> RequestCriteria.any().subject(null));
        assertThatIllegalArgumentException().isThrownBy(() -> RequestCriteria.any().resource("Document", null))
                .withMessageContaining("resourceWithoutId");
    }

    static AuthzRequest request(String subjectType, String subjectId, String action,
            String resourceType, String resourceId) {
        return new AuthzRequest(new Subject(subjectType, subjectId),
                new Resource(resourceType, resourceId), new Action(action));
    }
}
