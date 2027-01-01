package com.bigacl.authz.test;

import com.bigacl.authz.autoconfigure.AuthzPermissionEvaluator;
import com.bigacl.authz.autoconfigure.AuthzProperties;
import com.bigacl.authz.autoconfigure.DefaultSubjectResolver;
import com.bigacl.authz.core.model.AuthzContext;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;
import com.bigacl.authz.core.resolver.ResourceConverter;
import com.bigacl.authz.test.RecordedEvaluation.Outcome;
import com.bigacl.authz.test.internal.Answer;
import com.bigacl.authz.test.internal.MockAuthzState;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import com.bigacl.authz.test.internal.RequestCriteria;
import com.bigacl.authz.test.internal.Rule;
import com.bigacl.authz.test.internal.RuleOrigin;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.access.PermissionEvaluator;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The mock PDP behind the real {@link AuthzPermissionEvaluator}, without a Spring context.
 */
class MockPolicyDecisionPointWithRealPepTests {

    private static final Authentication ALICE = new TestingAuthenticationToken("alice", "n/a", "ROLE_USER");

    private final MockAuthzStateHolder holder = new MockAuthzStateHolder();

    private final MockAuthzState state = holder.begin();

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aPermitRuleGrantsAccess(boolean failClosed) {
        rule(RequestCriteria.any().action("read").resource("Document", "1"), Answer.permit());

        assertThat(pep(failClosed).hasPermission(ALICE, "1", "Document", "read")).isTrue();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void aDenyRuleRefusesAccess(boolean failClosed) {
        rule(RequestCriteria.any(), Answer.deny());

        assertThat(pep(failClosed).hasPermission(ALICE, "1", "Document", "read")).isFalse();
    }

    @Test
    void anErrorRuleRefusesAccessWhenFailClosed() {
        rule(RequestCriteria.any(), Answer.error(ErrorCode.CONNECTION_ERROR));

        assertThat(pep(true).hasPermission(ALICE, "1", "Document", "read")).isFalse();
        assertThat(state.evaluations()).singleElement()
                .extracting(RecordedEvaluation::outcome).isEqualTo(Outcome.ERROR);
    }

    @Test
    void anErrorRuleGrantsAccessWhenFailOpen() {
        rule(RequestCriteria.any(), Answer.error(ErrorCode.CONNECTION_ERROR));

        assertThat(pep(false).hasPermission(ALICE, "1", "Document", "read")).isTrue();
        assertThat(state.evaluations()).singleElement()
                .extracting(RecordedEvaluation::outcome).isEqualTo(Outcome.ERROR);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void anUnmatchedRequestIsRefusedWhateverTheFailClosedSetting(boolean failClosed) {
        rule(RequestCriteria.any().action("write"), Answer.permit());

        assertThat(pep(failClosed).hasPermission(ALICE, "1", "Document", "read")).isFalse();
        assertThat(state.evaluations()).singleElement()
                .extracting(RecordedEvaluation::outcome).isEqualTo(Outcome.UNMATCHED);
    }

    @Test
    void theRecordedRequestIsTheOneBuiltByTheRealPep() {
        rule(RequestCriteria.any(), Answer.permit());

        pep(true).hasPermission(ALICE, new Invoice("inv-7", "acme"), "approve");

        assertThat(state.evaluations()).singleElement().satisfies(evaluation -> {
            // DefaultSubjectResolver
            assertThat(evaluation.request().subject().type()).isEqualTo("user");
            assertThat(evaluation.request().subject().id()).isEqualTo("alice");
            assertThat(evaluation.request().subject().properties()).containsEntry("roles", List.of("ROLE_USER"));
            // InvoiceConverter
            assertThat(evaluation.request().resource().type()).isEqualTo("Invoice");
            assertThat(evaluation.request().resource().id()).isEqualTo("inv-7");
            assertThat(evaluation.request().resource().properties()).containsEntry("customer", "acme");
            assertThat(evaluation.request().action().name()).isEqualTo("approve");
            // context provider
            assertThat(evaluation.request().context().values()).containsEntry("tenant_id", "t1");
        });
    }

    @Test
    void aCallRejectedBeforeThePdpIsNotRecorded() {
        rule(RequestCriteria.any(), Answer.permit());

        assertThat(pep(true).hasPermission(null, "1", "Document", "read")).isFalse();
        assertThat(state.evaluations()).isEmpty();
    }

    private PermissionEvaluator pep(boolean failClosed) {
        AuthzProperties properties = new AuthzProperties();
        properties.setFailClosed(failClosed);
        return new AuthzPermissionEvaluator(
                new MockPolicyDecisionPoint(holder),
                new DefaultSubjectResolver("user"),
                List.of(new InvoiceConverter()),
                () -> AuthzContext.of("tenant_id", "t1"),
                null,
                properties);
    }

    private void rule(RequestCriteria criteria, Answer answer) {
        state.addRule(new Rule(criteria, answer, false, RuleOrigin.FLUENT, null));
    }

    record Invoice(String number, String customer) {
    }

    static class InvoiceConverter implements ResourceConverter {

        @Override
        public Resource convert(Object domainObject) {
            Invoice invoice = (Invoice) domainObject;
            return new Resource("Invoice", invoice.number(), Map.of("customer", invoice.customer()));
        }

        @Override
        public boolean supports(Class<?> clazz) {
            return Invoice.class.isAssignableFrom(clazz);
        }
    }
}
