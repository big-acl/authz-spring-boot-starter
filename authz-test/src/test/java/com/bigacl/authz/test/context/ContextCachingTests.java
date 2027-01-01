package com.bigacl.authz.test.context;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.ApplicationContext;
import org.springframework.test.context.TestContextManager;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The opt-in must not multiply application contexts.
 */
class ContextCachingTests {

    @SpringBootTest
    @AutoConfigureMockAuthz
    static class FirstOptedIn {
    }

    @SpringBootTest
    @AutoConfigureMockAuthz
    static class SecondOptedIn {
    }

    @SpringBootTest
    static class NotOptedIn {
    }

    @Test
    void testClassesThatOptInOnTheSameConfigurationShareOneContext() {
        assertThat(contextOf(FirstOptedIn.class)).isSameAs(contextOf(SecondOptedIn.class));
    }

    @Test
    void aTestClassThatDoesNotOptInGetsAnotherContext() {
        assertThat(contextOf(NotOptedIn.class)).isNotSameAs(contextOf(FirstOptedIn.class));
    }

    @Test
    void theCustomizerIsCreatedOnlyForClassesThatOptInAndHasValueEquality() {
        MockAuthzContextCustomizerFactory factory = new MockAuthzContextCustomizerFactory();

        assertThat(factory.createContextCustomizer(NotOptedIn.class, List.of())).isNull();
        assertThat(factory.createContextCustomizer(FirstOptedIn.class, List.of()))
                .isNotNull()
                .isEqualTo(factory.createContextCustomizer(SecondOptedIn.class, List.of()))
                .hasSameHashCodeAs(factory.createContextCustomizer(SecondOptedIn.class, List.of()));
    }

    /**
     * The context the Spring TestContext framework gives to a test class, from its cache.
     */
    private static ApplicationContext contextOf(Class<?> testClass) {
        return new TestContextManager(testClass).getTestContext().getApplicationContext();
    }
}
