package com.bigacl.authz.test.context;

import org.junit.jupiter.api.Test;

import java.net.URL;
import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class PackagingTests {

    private static final String MODULE_OUTPUT = "/authz-test/target/classes/";

    /**
     * An entry there would load the module in every application that has it on its
     * classpath, opt-in or not.
     */
    @Test
    void theModuleDeclaresNoAutoConfiguration() throws Exception {
        assertThat(resources("META-INF/spring/org.springframework.boot.autoconfigure.AutoConfiguration.imports"))
                .isNotEmpty()
                .noneMatch(url -> url.toString().contains(MODULE_OUTPUT));
    }

    @Test
    void theModuleRegistersItsContextCustomizerFactory() throws Exception {
        assertThat(resources("META-INF/spring.factories"))
                .anyMatch(url -> url.toString().contains(MODULE_OUTPUT));
    }

    private static List<URL> resources(String name) throws Exception {
        return Collections.list(PackagingTests.class.getClassLoader().getResources(name));
    }
}
