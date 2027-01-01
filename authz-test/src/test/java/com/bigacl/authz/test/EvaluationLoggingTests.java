package com.bigacl.authz.test;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.bigacl.authz.core.model.Action;
import com.bigacl.authz.core.model.AuthzRequest;
import com.bigacl.authz.core.model.Resource;
import com.bigacl.authz.core.model.Subject;
import com.bigacl.authz.core.pdp.PolicyEvaluationException;
import com.bigacl.authz.test.internal.DefaultMockAuthz;
import com.bigacl.authz.test.internal.EndOfTestChecks;
import com.bigacl.authz.test.internal.MockAuthzState;
import com.bigacl.authz.test.internal.MockAuthzStateHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class EvaluationLoggingTests {

    private static final AuthzRequest READ_DOC_1 = new AuthzRequest(new Subject("user", "alice"),
            new Resource("Document", "1"), new Action("read"));

    private final Logger logger = (Logger) LoggerFactory.getLogger("com.bigacl.authz.test");

    private final ListAppender<ILoggingEvent> appender = new ListAppender<>();

    private final MockAuthzStateHolder holder = new MockAuthzStateHolder();

    private final MockAuthzState state = holder.begin();

    private final MockAuthz authz = new DefaultMockAuthz(holder);

    private final MockPolicyDecisionPoint pdp = new MockPolicyDecisionPoint(holder);

    private Level previousLevel;

    @BeforeEach
    void capture() {
        previousLevel = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        appender.start();
        logger.addAppender(appender);
    }

    @AfterEach
    void restore() {
        logger.detachAppender(appender);
        logger.setLevel(previousLevel);
        holder.end();
    }

    @Test
    void eachEvaluationIsLoggedAtDebugWithItsRuleAndOutcome() {
        authz.when().action("read").resource("Document", "1").thenPermit();
        authz.when().action("delete").thenUnavailable();

        pdp.evaluate(READ_DOC_1);
        pdp.evaluate(new AuthzRequest(new Subject("user", "bob"), new Resource("Invoice", null), new Action("create")));
        assertThatThrownBy(() -> pdp.evaluate(new AuthzRequest(new Subject("user", "alice"),
                new Resource("Document", "1"), new Action("delete")))).isInstanceOf(PolicyEvaluationException.class);

        assertThat(appender.list).extracting(ILoggingEvent::getLevel).containsOnly(Level.DEBUG);
        assertThat(appender.list).extracting(ILoggingEvent::getFormattedMessage).containsExactly(
                "#1  subject=user/alice, action=read, resource=Document/1 → PERMIT"
                        + "  [rule: action=read, resource=Document/1 → PERMIT]",
                "#2  subject=user/bob, action=create, resource=Invoice (no id) → DENY (no matching rule)",
                "#3  subject=user/alice, action=delete, resource=Document/1 → ERROR CONNECTION_ERROR"
                        + "  [rule: action=delete → ERROR CONNECTION_ERROR]");
    }

    @Test
    void aPassingTestLogsNothingAboveDebug() {
        authz.permitAll().lenient();
        authz.when().action("read").thenPermit();
        pdp.evaluate(READ_DOC_1);
        authz.verify().action("read").once();
        authz.verifyNoMoreInteractions();

        assertThat(EndOfTestChecks.run(state)).isEmpty();
        assertThat(appender.list).isNotEmpty().allMatch(event -> event.getLevel() == Level.DEBUG);
    }
}
