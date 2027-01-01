package com.bigacl.authz.test.context;

import com.bigacl.authz.core.pdp.PolicyEvaluationException.ErrorCode;
import com.bigacl.authz.test.MockOutcome;
import com.bigacl.authz.test.WithMockPermission;
import com.bigacl.authz.test.internal.Answer;
import com.bigacl.authz.test.internal.RequestCriteria;
import com.bigacl.authz.test.internal.Rule;
import com.bigacl.authz.test.internal.RuleOrigin;
import org.springframework.core.annotation.MergedAnnotation;
import org.springframework.core.annotation.MergedAnnotations;
import org.springframework.core.annotation.MergedAnnotations.SearchStrategy;
import org.springframework.test.context.TestContextAnnotationUtils;

import java.lang.reflect.AnnotatedElement;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Turns the {@link WithMockPermission} annotations that apply to a test into rules.
 */
final class WithMockPermissionRules {

    private WithMockPermissionRules() {
    }

    /**
     * The rules of a test in installation order: those of the superclasses, of the enclosing
     * classes and of the test class, then those of the test method. Within one element,
     * source order.
     *
     * @throws IllegalStateException if an annotation is not usable as written
     */
    static List<Rule> of(Class<?> testClass, Method testMethod) {
        List<Rule> rules = new ArrayList<>();
        for (Class<?> type : classesFarthestFirst(testClass)) {
            String site = "@WithMockPermission on " + simpleName(type);
            declaredOn(type).forEach(annotation -> rules.add(rule(annotation, RuleOrigin.CLASS_ANNOTATION, site)));
        }
        String site = "@WithMockPermission on " + simpleName(testMethod.getDeclaringClass()) + "#" + testMethod.getName();
        declaredOn(testMethod).forEach(annotation -> rules.add(rule(annotation, RuleOrigin.METHOD_ANNOTATION, site)));
        return rules;
    }

    /**
     * Whether the annotation is present anywhere it would be looked for.
     */
    static boolean isDeclaredFor(Class<?> testClass, Method testMethod) {
        return !declaredOn(testMethod).isEmpty()
                || classesFarthestFirst(testClass).stream().anyMatch(type -> !declaredOn(type).isEmpty());
    }

    private static Set<Class<?>> classesFarthestFirst(Class<?> testClass) {
        Set<Class<?>> classes = new LinkedHashSet<>();
        collect(testClass, classes);
        return classes;
    }

    private static void collect(Class<?> type, Set<Class<?>> classes) {
        if (type == null || type == Object.class || classes.contains(type)) {
            return;
        }
        collect(type.getSuperclass(), classes);
        // Enclosing classes of @Nested tests, honouring @NestedTestConfiguration
        if (TestContextAnnotationUtils.searchEnclosingClass(type)) {
            collect(type.getEnclosingClass(), classes);
        }
        classes.add(type);
    }

    /**
     * The annotations present on the element itself, directly, repeated or through a
     * meta-annotation.
     */
    private static List<WithMockPermission> declaredOn(AnnotatedElement element) {
        return MergedAnnotations.from(element, SearchStrategy.DIRECT)
                .stream(WithMockPermission.class)
                .map(MergedAnnotation::synthesize)
                .toList();
    }

    private static Rule rule(WithMockPermission annotation, RuleOrigin origin, String site) {
        if (!annotation.resourceId().isEmpty() && annotation.resourceType().isEmpty()) {
            throw new IllegalStateException("authz-test: " + site + " sets resourceId (\"" + annotation.resourceId()
                    + "\") without resourceType. A resource id only has a meaning within a resource type.");
        }
        if (!annotation.reason().isEmpty() && annotation.outcome() != MockOutcome.DENY) {
            throw new IllegalStateException("authz-test: " + site + " sets a reason with outcome "
                    + annotation.outcome() + ". A reason is only given with outcome = MockOutcome.DENY.");
        }
        // A rule shared by the tests of a class is not expected to be matched by each of them
        boolean lenient = origin == RuleOrigin.CLASS_ANNOTATION || annotation.lenient();
        return new Rule(criteria(annotation), answer(annotation), lenient, origin, site);
    }

    private static RequestCriteria criteria(WithMockPermission annotation) {
        RequestCriteria criteria = RequestCriteria.any();
        if (!annotation.subject().isEmpty()) {
            criteria = annotation.subjectType().isEmpty()
                    ? criteria.subject(annotation.subject())
                    : criteria.subject(annotation.subjectType(), annotation.subject());
        } else if (!annotation.subjectType().isEmpty()) {
            criteria = criteria.subjectType(annotation.subjectType());
        }
        if (!annotation.action().isEmpty()) {
            criteria = criteria.action(annotation.action());
        }
        if (!annotation.resourceType().isEmpty()) {
            criteria = annotation.resourceId().isEmpty()
                    ? criteria.resource(annotation.resourceType())
                    : criteria.resource(annotation.resourceType(), annotation.resourceId());
        }
        return criteria;
    }

    private static Answer answer(WithMockPermission annotation) {
        return switch (annotation.outcome()) {
            case PERMIT -> Answer.permit();
            case DENY -> annotation.reason().isEmpty() ? Answer.deny() : Answer.deny(annotation.reason());
            case UNAVAILABLE -> Answer.error(ErrorCode.CONNECTION_ERROR);
            case TIMEOUT -> Answer.error(ErrorCode.TIMEOUT);
        };
    }

    private static String simpleName(Class<?> type) {
        String name = type.getName();
        return name.substring(name.lastIndexOf('.') + 1);
    }
}
