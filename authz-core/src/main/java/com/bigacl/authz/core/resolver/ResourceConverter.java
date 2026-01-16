package com.bigacl.authz.core.resolver;

import com.bigacl.authz.core.model.Resource;

/**
 * Converts domain objects to Resource for authorization evaluation.
 * Implementations can define how different domain objects are converted to resources.
 */
public interface ResourceConverter {

    /**
     * Converts a domain object to a Resource.
     *
     * @param domainObject The domain object to convert
     * @return The converted Resource
     * @throws IllegalArgumentException if the object cannot be converted
     */
    Resource convert(Object domainObject);

    /**
     * Checks if this converter supports the given class.
     *
     * @param clazz The class to check
     * @return true if this converter can convert instances of the class
     */
    boolean supports(Class<?> clazz);

    /**
     * Returns the priority of this converter.
     * Higher values indicate higher priority.
     * Default priority is 0.
     *
     * @return The priority value
     */
    default int getPriority() {
        return 0;
    }
}
